// mercabridge: turns a Mercatura node's JSON-RPC into the stratum v1 dialect mercaminer
// speaks, for solo mining. Long-polls getblocktemplate, builds the coinbase / merkle /
// witness commitment, verifies shares with the reference MercaHash V2 (thread pool),
// submits blocks on a network-target hit.
//
// Protocol ground truth: MCA-STRATUM.md (https://mca.suprnova.cc/downloads/MCA-STRATUM.md);
// consensus side: Mercatura-Core sources (getblocktemplate, miner, consensus).
//
// 0.2.0+: stand-alone reactor (no per-connection threads), config file + env + CLI,
// multi-worker with variable difficulty, per-job share de-duplication, stale/tip
// check, multi-output coinbase builder, Hoosat-style stats table + Prometheus.
//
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
#include <sys/stat.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/random.h>
#include <libgen.h>
#include <math.h>
#include <fcntl.h>
#include <ctype.h>

#include "mercahash2.h"
#include "sha256.h"
#include "u256.h"
#include "json_mini.h"

#define MB_VER "0.3.4"
#define MAXTX 512
#define TXD_MAX (384 * 1024)
#define BLK_MAX (8 * 1024 * 1024)
#define EN1_SZ 4          // extranonce1 is fixed at 4 bytes
#define EN2_MAX 8         // extranonce2 size is configurable 1..8
#define REPUSH_MS 15000   // same previousblockhash: re-push a job at most once per 15 s
#define RBUF_CAP (64 * 1024)
#define OBJ_CAP (16 * 1024)
#define CBOUT_MAX 6
#define SEEN_SLOTS 65536

// ---------------------------------------------------------------- config

typedef struct {
    char listen[128];        // stratum listen addr:port
    int  prom_port;          // 0 disables
    char prom_host[64];
    int  print_stats;
    int  log_stats;
    int  show_address;
    double min_share_diff;
    double init_share_diff;  // 0 == min_share_diff
    double dev_fee;          // percent of each block reward paid to the developer (0 = off)
    double shares_per_min;
    int  var_diff;
    int  en2sz;
    int  max_workers;
    int  max_conns_per_ip;
    int  idle_timeout_s;
    int  stall_timeout_s;
    int  verifier_threads;
    int  share_queue;
    int  poll_timeout;
    char rpc_url[256];
    char rpc_cookie[512];
    char rpc_user[256];
    char rpc_pass[256];
    char payout_address[256];
    char config_file[512];
} cfg_t;

// Static defaults so the selftest (which #includes this file and has no main) sees a
// fully-populated config. Precedence at run time: static < config file < env < CLI.
static cfg_t cfg = {
    .listen         = "0.0.0.0:3333",
    .prom_port      = 2114,
    .prom_host      = "0.0.0.0",
    .print_stats    = 1,
    .log_stats      = 1,
    .show_address   = 0,
    .min_share_diff = 1e-6,
    .init_share_diff= 0,
    .dev_fee        = 0.5,
    .shares_per_min = 20,
    .var_diff       = 1,
    .en2sz          = 4,
    .max_workers    = 1024,
    .max_conns_per_ip = 16,
    .idle_timeout_s = 300,
    .stall_timeout_s  = 60,
    .verifier_threads = 4,
    .share_queue    = 8192,
    .poll_timeout   = 70,
};

static FILE *g_logf = NULL;
static char g_logdir[512] = ".";
static char g_blockdir[600];
static char g_logfile[1024]; // log_to_file / --log target (optional)
static atomic_int g_stop = 0;

// ---------------------------------------------------------------- logging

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

// hex string (even length) display -> storage. For the 256-bit target.
static int hex_disp_to_storage_hex(const char *hex, uint8_t out[32])
{
    if (strlen(hex) != 64) return -1;
    if (hex2bin(hex, out, 32)) return -1;
    reverse32(out);
    return 0;
}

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
    uint32_t seq[4096];
    size_t sn = 0;
    for (size_t i = 0; i < hrpn; i++) seq[sn++] = (uint32_t)(lc[i] >> 5);
    seq[sn++] = 0;
    for (size_t i = 0; i < hrpn; i++) seq[sn++] = (uint32_t)(lc[i] & 31);
    for (size_t i = 0; i < dn; i++) seq[sn++] = data[i];
    uint32_t pm = b32_polymod(seq, sn);
    int is_m = (pm == 0x2bc830a3);
    if (pm != 1 && !is_m) return -1;

    int ver = (int)data[0];
    if (ver > 16) return -1;
    if (ver == 0 && is_m) return -1;
    if (ver != 0 && !is_m) return -1;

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
        if (progl != 20) return -1;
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

static int bip34_encode(uint64_t h, uint8_t out[10])
{
    if (h == 0) { out[0] = 0x00; return 1; }
    if (h <= 16) { out[0] = (uint8_t)(0x50 + h); return 1; }
    uint8_t num[9];
    int n = 0;
    while (h) { num[n++] = (uint8_t)(h & 0xff); h >>= 8; }
    if (n && (num[n - 1] & 0x80)) num[n++] = 0x00;
    out[0] = (uint8_t)n;
    memcpy(out + 1, num, n);
    return n + 1;
}

// ---------------------------------------------------------------- merkle (coinbase = leaf 0, always left)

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

// ---------------------------------------------------------------- per-job share de-duplication

// A share is (en1, en2, ntime, nonce). en1 is 4 B, en2 up to 8 B, ntime/nonce 4 B each.
// Key = en1(4) || en2 zero-padded to 8 || ntime LE(4) || nonce LE(4) = 20 B. FNV-1a index,
// linear probe; an exhausted probe fail-opens (accepts) rather than rejecting real shares.
typedef struct {
    pthread_mutex_t lock;
    uint8_t key[SEEN_SLOTS][20];
    uint8_t used[SEEN_SLOTS];
} seen_t;

static void seen_free(seen_t *s)
{
    if (!s) return;
    pthread_mutex_destroy(&s->lock);
    free(s);
}

// Returns 1 (new), 0 (duplicate), -1 (probe exhausted: accept).
static int seen_add(seen_t *s, const uint8_t en1[EN1_SZ], const uint8_t *en2, int en2sz,
                    uint32_t ntime, uint32_t nonce)
{
    if (!s) return 1;
    uint8_t key[20];
    memset(key, 0, sizeof key);
    memcpy(key, en1, EN1_SZ);
    memcpy(key + 4, en2, (size_t)(en2sz > 8 ? 8 : en2sz));
    put_le32(key + 12, ntime);
    put_le32(key + 16, nonce);
    uint32_t h = 2166136261u;
    for (int i = 0; i < 20; i++) { h ^= key[i]; h *= 16777619u; }
    pthread_mutex_lock(&s->lock);
    for (int probe = 0; probe < 64; probe++) {
        int idx = (int)((h + (uint32_t)probe * 16777619u) & (SEEN_SLOTS - 1));
        if (!s->used[idx]) {
            s->used[idx] = 1;
            memcpy(s->key[idx], key, 20);
            pthread_mutex_unlock(&s->lock);
            return 1;
        }
        if (memcmp(s->key[idx], key, 20) == 0) {
            pthread_mutex_unlock(&s->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&s->lock);
    return -1;
}

// ---------------------------------------------------------------- job / template

typedef struct {
    size_t len;
    uint8_t *data;
    uint8_t txid[32];
    uint8_t wtxid[32];
} rtx;

typedef struct job_s {
    atomic_int refcnt;
    uint64_t seq;
    char id[17];
    uint8_t prev[32];
    uint32_t version, nbits;
    uint64_t height;
    uint32_t mintime, curtime;
    uint64_t value;
    uint8_t net_target[32];
    rtx tx[MAXTX];
    int ntx;
    uint8_t branch[MAXTX][32];
    uint8_t merkle[32];
    uint8_t witroot[32];
    uint8_t commit[32];
    uint8_t cb1[96];
    size_t cb1_len;
    uint8_t cb2[512];
    size_t cb2_len;
    char longpoll[128];
    int branch_depth;
    time_t t_made;
    seen_t *seen;
} job_t;

// The type name is job_t (a typedef) for selftest compatibility.
typedef struct job_s job_t;

static job_t *g_cur = NULL;
static job_t *g_prev = NULL;
static pthread_mutex_t g_joblock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_spk[44];
static int g_spklen;
// Developer fee (disclosed in the README): dev_fee percent of every block reward is paid to DEV_FEE_ADDRESS by a
// second coinbase output. dev_fee: 0 (config), MCA_DEV_FEE=0 or --dev-fee 0 turns it off; nothing else changes.
#ifndef DEV_FEE_ADDRESS
#define DEV_FEE_ADDRESS "mca1zj995x2fmwp75a8ee4wu5z55su565ddg2wlujartvxnz2htd7lckqsxxsq8"
#endif
#define DEV_FEE_MAX 5.0
static uint8_t g_devspk[44];
static int g_devspklen;      // 0 = no fee output
static uint32_t g_dev_ppm;   // fee in parts per million of the block reward
static atomic_ullong g_net_height = 0;
static double g_net_diff = 0;
static double g_net_rate = 0;
static pthread_mutex_t g_statl = PTHREAD_MUTEX_INITIALIZER;
static atomic_ullong g_last_notify = 0;

static void job_ref(job_t *j) { atomic_fetch_add_explicit(&j->refcnt, 1, memory_order_relaxed); }

static void job_free_tx(job_t *j)
{
    for (int i = 0; i < j->ntx; i++) free(j->tx[i].data);
    j->ntx = 0;
}

static void job_unref(job_t *j)
{
    if (!j) return;
    if (atomic_fetch_sub_explicit(&j->refcnt, 1, memory_order_relaxed) != 1) return;
    job_free_tx(j);
    seen_free(j->seen);
    free(j);
}

// Mercatura commitment output: OP_RETURN 0x24 0xaa 0x21 0xa9 0xed <32-byte payload>.
static const uint8_t COMMIT_PREFIX[6] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};

#define CB_TX_VERSION 2u

// A coinbase payout output.
typedef struct {
    const uint8_t *spk;
    int spklen;
    uint64_t value;
} cbout_t;

// Build the coinbase base serialization as two halves with an en1/en2 gap, supporting up
// to CBOUT_MAX payout outputs (exact integer arithmetic). The outputs sum is whatever the
// caller provides; the bridge passes a single output whose value is the coinbasevalue, so
// the sum always equals the template's coinbasevalue.
//   cb1 = version + vin(1) + prevout(32 zero + 0xffffffff) + scriptSig len + BIP34
//   cb2 = sequence + vout(n+1) + payouts... + commitment + locktime
static void build_coinbase_parts2(job_t *j, const cbout_t *outs, int nouts, int en2sz)
{
    uint8_t ss[10];
    int sslen = bip34_encode(j->height, ss);
    int scriptlen = sslen + EN1_SZ + en2sz;

    uint8_t *p = j->cb1;
    size_t n = 0;
    put_le32(p + n, CB_TX_VERSION); n += 4;
    p[n++] = 1; // vin
    memset(p + n, 0, 32); n += 32;
    put_le32(p + n, 0xffffffffu); n += 4;
    p[n++] = (uint8_t)scriptlen;
    memcpy(p + n, ss, sslen); n += sslen;
    j->cb1_len = n;

    p = j->cb2;
    n = 0;
    put_le32(p + n, 0xfffffffeu); n += 4; // sequence (BIP69: 0xfffffffe)
    p[n++] = (uint8_t)(nouts + 1);        // vout (payouts + commitment)
    for (int i = 0; i < nouts; i++) {
        put_le64(p + n, outs[i].value); n += 8;
        p[n++] = (uint8_t)outs[i].spklen;
        memcpy(p + n, outs[i].spk, (size_t)outs[i].spklen); n += (size_t)outs[i].spklen;
    }
    put_le64(p + n, 0); n += 8;           // commitment output, value 0
    p[n++] = 38;                          // script length (6 + 32)
    memcpy(p + n, COMMIT_PREFIX, 6); n += 6;
    memcpy(p + n, j->commit, 32); n += 32;
    put_le32(p + n, (uint32_t)(j->height - 1)); n += 4; // locktime = height - 1
    j->cb2_len = n;
}

// The developer's share of a block reward: floor(value * ppm / 1e6), exact in 64 bits.
static uint64_t dev_fee_of(uint64_t value, uint32_t ppm)
{
    return value / 1000000u * ppm + value % 1000000u * ppm / 1000000u;
}

// Production wrapper: the whole reward to the payout address, or (dev fee on) the reward minus the
// fee to the payout address and the fee to the developer. The two values always sum to the reward.
static void build_coinbase_parts(job_t *j)
{
    const uint64_t fee = g_devspklen ? dev_fee_of(j->value, g_dev_ppm) : 0;
    if (fee == 0) {
        cbout_t out = { g_spk, g_spklen, j->value };
        build_coinbase_parts2(j, &out, 1, cfg.en2sz);
        return;
    }
    cbout_t outs[2] = { { g_spk, g_spklen, j->value - fee }, { g_devspk, g_devspklen, fee } };
    build_coinbase_parts2(j, outs, 2, cfg.en2sz);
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

    static uint8_t tleaves[MAXTX + 1][32];
    memset(tleaves[0], 0, 32);
    for (int i = 0; i < j->ntx; i++) memcpy(tleaves[i + 1], j->tx[i].txid, 32);
    merkle_path(tleaves, j->ntx + 1, j->merkle, j->branch);
    j->branch_depth = 0;
    {
        int c = j->ntx + 1;
        while (c > 1) { c = (c + 1) / 2; j->branch_depth++; }
    }

    static uint8_t wleaves[MAXTX + 1][32];
    static uint8_t wbranch[MAXTX][32];
    memset(wleaves[0], 0, 32);
    for (int i = 0; i < j->ntx; i++) memcpy(wleaves[i + 1], j->tx[i].wtxid, 32);
    merkle_path(wleaves, j->ntx + 1, j->witroot, wbranch);

    {
        uint8_t chk[64];
        memcpy(chk, j->witroot, 32);
        memset(chk + 32, 0, 32);
        sha256d(chk, 64, j->commit);
    }
    if (have_tpl_commit && memcmp(tpl_commit, j->commit, 32)) {
        logf_("template: commitment differs from node default_witness_commitment; using ours");
    }

    build_coinbase_parts(j);
    return 0;
}

// ---------------------------------------------------------------- block submission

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
static int build_block(job_t *j, const uint8_t en1[EN1_SZ], const uint8_t en2[EN2_MAX], int en2sz,
                       uint32_t ntime, uint32_t nonce, const uint8_t merkle[32],
                       uint8_t **out, size_t *outlen)
{
    size_t txsum = 0;
    for (int i = 0; i < j->ntx; i++) txsum += j->tx[i].len;
    size_t need = 80 + 5 + (j->cb1_len + j->cb2_len + EN1_SZ + (size_t)en2sz + 36) + txsum;
    if (need > BLK_MAX) return -1;
    uint8_t *b = (uint8_t *)malloc(need);
    size_t n = 0;
    put_le32(b + n, j->version); n += 4;
    memcpy(b + n, j->prev, 32); n += 32;
    memcpy(b + n, merkle, 32); n += 32;
    put_le32(b + n, ntime); n += 4;
    put_le32(b + n, j->nbits); n += 4;
    put_le32(b + n, nonce); n += 4;

    write_varint(b, (uint64_t)j->ntx + 1, &n);

    memcpy(b + n, j->cb1, 4); n += 4;
    b[n++] = 0x00; b[n++] = 0x01;
    memcpy(b + n, j->cb1 + 4, j->cb1_len - 4); n += j->cb1_len - 4;
    memcpy(b + n, en1, EN1_SZ); n += EN1_SZ;
    memcpy(b + n, en2, (size_t)en2sz); n += (size_t)en2sz;
    memcpy(b + n, j->cb2, j->cb2_len - 4); n += j->cb2_len - 4;
    b[n++] = 0x01;
    b[n++] = 0x20;
    memset(b + n, 0, 32); n += 32;
    memcpy(b + n, j->cb2 + j->cb2_len - 4, 4); n += 4;

    for (int i = 0; i < j->ntx; i++) {
        memcpy(b + n, j->tx[i].data, j->tx[i].len);
        n += j->tx[i].len;
    }
    *out = b;
    *outlen = n;
    return 0;
}

// ---------------------------------------------------------------- worker table

typedef struct worker_s {
    char label[128];
    char wallet[256];
    uint64_t acc, stale, invalid, dup, blocks, accepted, disconnects, jobs_sent;
    double diff_acc;
    struct { uint32_t t; double work; } win[60];
    struct { uint32_t t; double work; } w24[1440];
    uint32_t ip;
    double diff;
    double exp_blk;    // blocks this worker's accepted shares were expected to find (sum of share diff / network diff)
    time_t t_start, last_active, last_block;
    struct worker_s *next;
} worker_t;

static worker_t *g_wk = NULL;
static pthread_mutex_t g_wkl = PTHREAD_MUTEX_INITIALIZER;
static int g_wkcount = 0;

static void worker_split(const char *user, char *label, size_t lc, char *wallet, size_t wc)
{
    const char *dot = strchr(user, '.');
    size_t wl = dot ? (size_t)(dot - user) : strlen(user);
    if (wl >= wc) wl = wc - 1;
    memcpy(wallet, user, wl); wallet[wl] = 0;
    size_t ll = strlen(user);
    if (ll >= lc) ll = lc - 1;
    memcpy(label, user, ll); label[ll] = 0;
}

// Name shown in the console tables: the part of the login after the first dot (the rig name of
// "address.rig"); a login with no dot is shown as it is, shortened in the middle if it is long.
static const char *worker_show(const char *login, char *out, size_t n)
{
    const char *dot = login ? strchr(login, '.') : NULL;
    const char *s = dot && dot[1] ? dot + 1 : (login && login[0] ? login : "-");
    size_t l = strlen(s);
    if (l < n) memcpy(out, s, l + 1);
    else snprintf(out, n, "%.*s..%s", (int)(n - 7), s, s + l - 4);
    return out;
}

static worker_t *worker_get(const char *user)
{
    if (!user || !user[0]) return NULL;
    for (worker_t *w = g_wk; w; w = w->next)
        if (!strcmp(w->label, user)) return w;
    if (g_wkcount >= cfg.max_workers) return NULL;
    worker_t *w = (worker_t *)calloc(1, sizeof *w);
    if (!w) return NULL;
    worker_split(user, w->label, sizeof w->label, w->wallet, sizeof w->wallet);
    w->t_start = w->last_active = time(NULL);
    w->next = g_wk;
    g_wk = w;
    g_wkcount++;
    return w;
}

// work units: a share at difficulty d represents 2^32 * d hashes
// (the share target is (2^224 - 2^208) / d).
static void worker_add_share(worker_t *w, double diff)
{
    if (!w) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_statl);
    double nd = g_net_diff;
    pthread_mutex_unlock(&g_statl);
    pthread_mutex_lock(&g_wkl);
    w->acc++;
    w->diff_acc += diff;
    if (nd > 0 && diff > 0) w->exp_blk += diff < nd ? diff / nd : 1.0;
    w->diff = diff;
    w->last_active = now;
    double work = diff > 0 ? 4294967296.0 * diff : 0;
    uint32_t slot = (uint32_t)(now % 60);
    if (w->win[slot].t != (uint32_t)now) { w->win[slot].t = (uint32_t)now; w->win[slot].work = 0; }
    w->win[slot].work += work;
    uint32_t m = (uint32_t)(now / 60);
    uint32_t wi = m % 1440;
    if (w->w24[wi].t != m) { w->w24[wi].t = m; w->w24[wi].work = 0; }
    w->w24[wi].work += work;
    pthread_mutex_unlock(&g_wkl);
}

static void worker_inc(worker_t *w, const char *field)
{
    if (!w) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_wkl);
    if (!strcmp(field, "acc")) w->acc++;
    else if (!strcmp(field, "stale")) w->stale++;
    else if (!strcmp(field, "invalid")) w->invalid++;
    else if (!strcmp(field, "dup")) w->dup++;
    else if (!strcmp(field, "disconnects")) w->disconnects++;
    w->last_active = now;
    pthread_mutex_unlock(&g_wkl);
}

// ---------------------------------------------------------------- worker error counters

typedef struct werr_s {
    char wallet[256];
    char error[32];
    uint64_t n;
    struct werr_s *next;
} werr_t;

static werr_t *g_werrl = NULL;
static pthread_mutex_t g_werrl_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_werrcount = 0;

static void werr_add(const char *wallet, const char *error)
{
    if (!wallet || !wallet[0] || !error) return;
    pthread_mutex_lock(&g_werrl_lock);
    for (werr_t *e = g_werrl; e; e = e->next) {
        if (!strcmp(e->wallet, wallet) && !strcmp(e->error, error)) {
            e->n++;
            pthread_mutex_unlock(&g_werrl_lock);
            return;
        }
    }
    if (g_werrcount < 8192) { // cap: error labels come from the network
        werr_t *e = (werr_t *)calloc(1, sizeof *e);
        if (e) {
            snprintf(e->wallet, sizeof e->wallet, "%s", wallet);
            snprintf(e->error, sizeof e->error, "%s", error);
            e->n = 1;
            e->next = g_werrl;
            g_werrl = e;
            g_werrcount++;
        }
    }
    pthread_mutex_unlock(&g_werrl_lock);
}

// ---------------------------------------------------------------- reject buckets

static uint64_t g_rej_dup = 0, g_rej_inconcl = 0;
typedef struct { char reason[48]; uint64_t n; } rejother_t;
static rejother_t g_rej_other[16];
static pthread_mutex_t g_rejl = PTHREAD_MUTEX_INITIALIZER;

static void add_rej_dup(void) { pthread_mutex_lock(&g_rejl); g_rej_dup++; pthread_mutex_unlock(&g_rejl); }
static void add_rej_inconcl(void) { pthread_mutex_lock(&g_rejl); g_rej_inconcl++; pthread_mutex_unlock(&g_rejl); }

static void add_rej_other(const char *reason)
{
    pthread_mutex_lock(&g_rejl);
    for (int i = 0; i < 16; i++) {
        if (g_rej_other[i].n == 0 || !strcmp(g_rej_other[i].reason, reason)) {
            if (g_rej_other[i].n == 0)
                snprintf(g_rej_other[i].reason, sizeof g_rej_other[i].reason, "%s",
                         reason ? reason : "?");
            g_rej_other[i].n++;
            break;
        }
    }
    pthread_mutex_unlock(&g_rejl);
}

// ---------------------------------------------------------------- stratum connections

typedef struct conn_s {
    atomic_int refcnt;
    int fd;
    volatile int dead;
    uint32_t ip;
    time_t t_start, last_rx, last_any, partial_since;
    uint8_t *rbuf;
    size_t rlen;
    uint8_t en1[EN1_SZ];
    char en1hex[EN1_SZ * 2 + 1];
    char worker[256];
    char wallet[256];
    int subscribed, authorized, fixed;
    double diff, prev_diff;
    atomic_int vd_shares;
    time_t vd_t0;
    int vd_widx;
    worker_t *wk;
    pthread_mutex_t wlock;
    uint64_t jobs_sent;
    struct conn_s *next;
} conn_t;

static conn_t *g_conl = NULL;
static pthread_mutex_t g_conl_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_conncount = 0;

static conn_t *conn_ref(conn_t *c)
{
    if (c) atomic_fetch_add_explicit(&c->refcnt, 1, memory_order_relaxed);
    return c;
}

static void conn_unref(conn_t *c)
{
    if (!c) return;
    if (atomic_fetch_sub_explicit(&c->refcnt, 1, memory_order_relaxed) != 1) return;
    pthread_mutex_destroy(&c->wlock);
    free(c->rbuf);
    free(c);
}

static conn_t *conn_new(int fd, uint32_t ip)
{
    conn_t *c = (conn_t *)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->refcnt = 1; // list ref
    c->fd = fd;
    {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    c->ip = ip;
    time_t now = time(NULL);
    c->t_start = c->last_rx = c->last_any = now;
    c->rbuf = (uint8_t *)malloc(RBUF_CAP);
    c->diff = cfg.init_share_diff > 0 ? cfg.init_share_diff : cfg.min_share_diff;
    c->diff = c->diff < cfg.min_share_diff ? cfg.min_share_diff : c->diff;
    c->prev_diff = c->diff;
    c->vd_t0 = now;
    pthread_mutex_init(&c->wlock, NULL);
    c->next = g_conl;
    g_conl = c;
    g_conncount++;
    return c;
}

// Caller must hold g_conl_lock. Unlinks and drops the list ref (may free c).
static void conn_unlink(conn_t *c)
{
    conn_t **pp = &g_conl;
    while (*pp && *pp != c) pp = &(*pp)->next;
    if (*pp) *pp = c->next;
    g_conncount--;
    conn_unref(c); // list ref
}

static void conn_send_nolock(conn_t *c, const char *line)
{
    if (c->dead || c->fd < 0) return;
    size_t n = strlen(line), off = 0;
    while (off < n) {
        int k = send(c->fd, line + off, n - off, MSG_NOSIGNAL);
        if (k <= 0) { c->dead = 1; return; }
        off += (size_t)k;
    }
    c->last_any = time(NULL);
}

static void conn_send(conn_t *c, const char *line)
{
    pthread_mutex_lock(&c->wlock);
    conn_send_nolock(c, line);
    pthread_mutex_unlock(&c->wlock);
}

// Escape a string for embedding in a JSON string literal (without the quotes).
static void json_escape(const char *s, char *out, size_t cap)
{
    size_t o = 0;
    for (const char *p = s; *p && o + 7 < cap; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch == '"' || ch == '\\') { out[o++] = '\\'; out[o++] = (char)ch; }
        else if (ch < 0x20) { o += (size_t)snprintf(out + o, cap - o, "\\u%04x", ch); }
        else out[o++] = (char)ch;
    }
    out[o] = 0;
}

// Echo a request id verbatim (numeric raw text, string re-escaped, bool, or null).
static void id_to_str(jnode *idn, char *out, size_t cap)
{
    if (!idn) { snprintf(out, cap, "null"); return; }
    if (idn->t == JN_NUM && idn->s) {
        size_t n = strlen(idn->s);
        if (n >= cap) n = cap - 1;
        memcpy(out, idn->s, n);
        out[n] = 0;
    } else if (idn->t == JN_STR && idn->s) {
        out[0] = '"';
        char esc[512];
        json_escape(idn->s, esc, sizeof esc);
        size_t n = strlen(esc);
        if (n + 2 > cap) n = cap - 2;
        memcpy(out + 1, esc, n);
        out[n + 1] = '"';
        out[n + 2] = 0;
    } else if (idn->t == JN_BOOL) {
        snprintf(out, cap, "%s", idn->b ? "true" : "false");
    } else {
        snprintf(out, cap, "null");
    }
}

static void conn_reply(conn_t *c, const char *rid, const char *result)
{
    char line[1024];
    snprintf(line, sizeof line, "{\"id\":%s,\"result\":%s,\"error\":null}\n", rid, result);
    conn_send(c, line);
}

static void conn_reply_err(conn_t *c, const char *rid, int code, const char *msg)
{
    char e[256], line[1024];
    char em[160];
    json_escape(msg, em, sizeof em);
    snprintf(e, sizeof e, "{\"code\":%d,\"message\":\"%s\"}", code, em);
    snprintf(line, sizeof line, "{\"id\":%s,\"result\":null,\"error\":%s}\n", rid, e);
    conn_send(c, line);
}

// ---------------------------------------------------------------- job push

// Caller holds g_joblock. Sends (optionally) set_difficulty + a notify to every subscribed
// non-dead connection, or to `only` when non-NULL. clean=0 is the 15 s keepalive re-notify
// (same job id, no set_difficulty) that keeps the miner's no-progress timer happy.
static void push_job(job_t *j, int clean, int send_diff, conn_t *only)
{
    if (!j) return;
    char prevhex[65], cb1h[256], cb2h[512];
    storage_to_hex(j->prev, prevhex);
    bin2hex(j->cb1, (int)j->cb1_len, cb1h);
    bin2hex(j->cb2, (int)j->cb2_len, cb2h);

    pthread_mutex_lock(&g_conl_lock);
    for (conn_t *c = g_conl; c; c = c->next) {
        if (only && c != only) continue;
        if (c->dead || c->fd < 0 || !c->subscribed) continue;
        if (!c->authorized) continue;

        char buf[8192];
        int off = 0;
        if (send_diff)
            off = snprintf(buf + off, sizeof buf - (size_t)off,
                           "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}\n", c->diff);
        off += snprintf(buf + off, sizeof buf - (size_t)off,
                        "{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"%s\",\"%s\",\"%s\",\"%s\",[",
                        j->id, prevhex, cb1h, cb2h);
        for (int b = 0; b < j->branch_depth; b++) {
            char bh[65];
            storage_to_hex(j->branch[b], bh);
            off += snprintf(buf + off, sizeof buf - (size_t)off, "%s\"%s\"", b ? "," : "", bh);
        }
        snprintf(buf + off, sizeof buf - (size_t)off,
                 "],\"%08x\",\"%08x\",\"%08x\",%s]}\n",
                 j->version, j->nbits, j->curtime, clean ? "true" : "false");

        pthread_mutex_lock(&c->wlock);
        conn_send_nolock(c, buf);
        pthread_mutex_unlock(&c->wlock);
        c->jobs_sent++;
        if (send_diff) {
            // New job with a fresh set_difficulty: restart the vardiff tracker.
            c->vd_t0 = time(NULL);
            c->vd_widx = 0;
            atomic_store_explicit(&c->vd_shares, 0, memory_order_relaxed);
        }
        if (c->wk) {
            pthread_mutex_lock(&g_wkl);
            c->wk->jobs_sent++;
            pthread_mutex_unlock(&g_wkl);
        }
    }
    pthread_mutex_unlock(&g_conl_lock);
}

// ---------------------------------------------------------------- RPC client

static void auth_header(char *out, size_t cap)
{
    if (cfg.rpc_cookie[0]) {
        FILE *f = fopen(cfg.rpc_cookie, "r");
        char line[1024] = {0};
        if (f && fgets(line, sizeof line, f)) {
            line[strcspn(line, "\r\n")] = 0;
            static char b64[1536];
            // base64 of the whole line
            static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            int o = 0;
            const uint8_t *in = (const uint8_t *)line;
            int n = (int)strlen(line);
            for (int i = 0; i < n; i += 3) {
                uint32_t v = (uint32_t)in[i] << 16;
                if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
                if (i + 2 < n) v |= in[i + 2];
                b64[o++] = T[(v >> 18) & 63];
                b64[o++] = T[(v >> 12) & 63];
                b64[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
                b64[o++] = i + 2 < n ? T[v & 63] : '=';
            }
            b64[o] = 0;
            snprintf(out, cap, "Authorization: Basic %s\r\n", b64);
            fclose(f);
            return;
        }
        if (f) fclose(f);
    }
    char up[512];
    snprintf(up, sizeof up, "%s:%s", cfg.rpc_user, cfg.rpc_pass);
    static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static char b64[768];
    int o = 0;
    const uint8_t *in = (const uint8_t *)up;
    int n = (int)strlen(up);
    for (int i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        b64[o++] = T[(v >> 18) & 63];
        b64[o++] = T[(v >> 12) & 63];
        b64[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
        b64[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    b64[o] = 0;
    snprintf(out, cap, "Authorization: Basic %s\r\n", b64);
}

static int http_post(const char *body, char **out, char **err, int *http_code, int timeout_s)
{
    // parse host:port from cfg.rpc_url
    static char host[128];
    static int port;
    const char *u = cfg.rpc_url;
    if (!strncmp(u, "http://", 7)) u += 7;
    if (strchr(u, '@')) u = strchr(u, '@') + 1;
    const char *cp = strchr(u, ':');
    const char *sl = strchr(u, '/');
    size_t hl = strlen(u);
    if (cp && (size_t)(cp - u) < hl) hl = (size_t)(cp - u);
    if (sl && (size_t)(sl - u) < hl) hl = (size_t)(sl - u);
    if (hl >= sizeof host) hl = sizeof host - 1;
    memcpy(host, u, hl); host[hl] = 0;
    port = (cp && (size_t)(cp - u) == hl) ? atoi(cp + 1) : 8332;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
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
                      host, port, MB_VER, auth, strlen(body), body);
    if (rn < 0) { close(fd); *err = strdup("RPC format error"); return -1; }
    char *reqbuf = (char *)malloc((size_t)rn + 1);
    if (!reqbuf) { close(fd); *err = strdup("out of memory"); return -1; }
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
             host, port, MB_VER, auth, strlen(body), body);
    size_t off = 0;
    while (off < (size_t)rn) {
        int k = send(fd, reqbuf + off, (size_t)rn - off, MSG_NOSIGNAL);
        if (k <= 0) { free(reqbuf); close(fd); *err = strdup("RPC send failed"); return -1; }
        off += (size_t)k;
    }
    free(reqbuf);

    size_t cap = 8192, len = 0;
    char *rb = (char *)malloc(cap);
    time_t deadline = time(NULL) + timeout_s;
    int code = 0;
    for (;;) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            free(rb); close(fd); *err = strdup("stopping"); return -1;
        }
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval stv = {10, 0};
        int r = select(fd + 1, &rf, NULL, NULL, &stv);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(rb); close(fd); *err = strdup("RPC select failed"); return -1;
        }
        if (r == 0) {
            if (time(NULL) > deadline) { free(rb); close(fd); *err = strdup("RPC timeout"); return -1; }
            continue;
        }
        if (len + 65536 > cap) {
            while (cap < len + 65536) {
                cap *= 2;
                if (cap > 64u * 1024 * 1024) { free(rb); close(fd); *err = strdup("RPC response too large"); return -1; }
            }
            rb = (char *)realloc(rb, cap);
        }
        int k = recv(fd, rb + len, 65536, 0);
        if (k <= 0) break;
        len += (size_t)k;
    }
    close(fd);
    if (len < 5) { free(rb); *err = strdup("RPC empty response"); return -1; }
    rb[len] = 0;
    if (sscanf(rb, "HTTP/1.1 %d", &code) != 1) { free(rb); *err = strdup("RPC bad status line"); return -1; }
    *http_code = code;
    char *he = strstr(rb, "\r\n\r\n");
    if (!he) { free(rb); *err = strdup("RPC bad headers"); return -1; }
    char *bodyp = he + 4;
    int chunked = 0;
    char *cl = strstr(rb, "Content-Length:");
    char *te = strstr(rb, "Transfer-Encoding:");
    if (te && strstr(te, "chunked")) chunked = 1;
    if (!chunked) {
        if (!cl) { free(rb); *err = strdup("RPC missing content-length"); return -1; }
        size_t bl = (size_t)strtoul(cl + 15, NULL, 10);
        if ((size_t)(bodyp - rb) + bl > len) { free(rb); *err = strdup("RPC short body"); return -1; }
        *out = (char *)malloc(bl + 1);
        memcpy(*out, bodyp, bl);
        (*out)[bl] = 0;
        free(rb);
        return 0;
    }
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

static int rpc_call(const char *method, const char *params, jnode **out_root, char **errmsg)
{
    size_t blen = strlen(method) + strlen(params) + 64;
    char *body = (char *)malloc(blen);
    if (!body) { *errmsg = strdup("out of memory"); return -1; }
    snprintf(body, blen, "{\"id\":1,\"method\":\"%s\",\"params\":%s}", method, params);
    char *resp = NULL, *err = NULL;
    int http_code = 0;
    int rc = http_post(body, &resp, &err, &http_code, cfg.poll_timeout);
    if (rc < 0) { free(body); *errmsg = err; return -1; }
    if (http_code == 401 || http_code == 403) {
        free(resp);
        if (cfg.rpc_cookie[0]) {
            sleep(1);
            rc = http_post(body, &resp, &err, &http_code, cfg.poll_timeout);
            if (rc == 0 && (http_code == 401 || http_code == 403)) {
                free(resp); free(body); *errmsg = strdup("RPC auth failed (cookie rotated twice?)"); return -1;
            }
            if (rc < 0) { free(body); *errmsg = err; return -1; }
        } else {
            free(body); *errmsg = strdup("RPC auth failed (401)"); return -1;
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
    if (!root) { *errmsg = strdup("out of memory"); free(resp); return -1; }
    if (jn_parse(resp, root)) {
        *errmsg = strdup("RPC bad JSON");
        free(root); free(resp);
        return -1;
    }
    jnode *e = jn_get(root, "error");
    if (e && e->t != JN_NULL) {
        char buf[512];
        jnode *em = jn_get(e, "message");
        snprintf(buf, sizeof buf, "RPC error: %s", em && em->t == JN_STR ? em->s : "?");
        *errmsg = strdup(buf);
        jn_free_root(root);
        free(root); free(resp);
        return -1;
    }
    *out_root = root;
    free(resp);
    return 0;
}

// ---------------------------------------------------------------- block submission (verifier side)

static void save_rejected_block(job_t *j, conn_t *c, const char *hex)
{
    if (!g_logf || !hex) return;
    char name[1024];
    char wsan[128];
    for (int i = 0; i < (int)sizeof wsan - 1; i++) {
        char ch = c && c->wk ? c->wk->label[i] : 0;
        wsan[i] = (isalnum((unsigned char)ch) || ch == '.' || ch == '_') ? ch : '_';
    }
    wsan[sizeof wsan - 1] = 0;
    snprintf(name, sizeof name, "%s/block_%llu_%s_%lld.hex",
             g_blockdir, (unsigned long long)j->height, wsan[0] ? wsan : "x",
             (long long)time(NULL));
    FILE *f = fopen(name, "w");
    if (!f) return;
    setvbuf(f, NULL, _IOFBF, 65536);
    fprintf(f, "# mercabridge %s rejected block\n", MB_VER);
    fprintf(f, "# job %s height %llu worker %s\n", j->id, (unsigned long long)j->height,
            wsan[0] ? wsan : "-");
    fputs(hex, f);
    fputc('\n', f);
    fclose(f);
}

// Submit a candidate block. The job and conn are ref'd by the caller (still valid here).
static void submit_block2(job_t *j, conn_t *c, const uint8_t *en1, const uint8_t *en2, int en2sz,
                          uint32_t ntime, uint32_t nonce, const uint8_t merkle[32])
{
    uint8_t *blk = NULL;
    size_t blen = 0;
    if (build_block(j, en1, en2, en2sz, ntime, nonce, merkle, &blk, &blen)) {
        logf_("block build failed for job %s", j->id);
        return;
    }
    char *hex = (char *)malloc(2 * blen + 1);
    if (!hex) { free(blk); logf_("submit: hex alloc failed"); return; }
    bin2hex(blk, (int)blen, hex);
    free(blk);

    char *params = (char *)malloc(2 * blen + 8);
    if (!params) { free(hex); return; }
    snprintf(params, 2 * blen + 8, "[\"%s\"]", hex);

    int accepted = 0;
    jnode *root = NULL;
    char *err = NULL;
    if (rpc_call("submitblock", params, &root, &err) < 0) {
        logf_("submitblock RPC failed: %s", err);
        free(err);
        add_rej_other("rpc error");
    } else {
        jnode *res = jn_get(root, "result");
        if (res && res->t == JN_NULL) {
            accepted = 1;
        } else if (res && res->t == JN_STR) {
            if (!strcmp(res->s, "duplicate")) add_rej_dup();
            else if (!strcmp(res->s, "inconclusive")) add_rej_inconcl();
            else add_rej_other(res->s);
        } else {
            jnode *em = jn_get(root, "error");
            if (em && em->t == JN_OBJ) {
                jnode *mm = jn_get(em, "message");
                logf_("submitblock RPC error for job %s: %s", j->id,
                      mm && mm->t == JN_STR ? mm->s : "(no message)");
                add_rej_other("rpc error");
            }
        }
        jn_free_root(root);
        free(root);
    }
    free(params);

    // Block hash for the log line.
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

    pthread_mutex_lock(&g_wkl);
    if (c && c->wk) {
        c->wk->blocks++;
        c->wk->last_block = time(NULL);
        if (accepted) c->wk->accepted++;
    }
    pthread_mutex_unlock(&g_wkl);

    logf_("BLOCK FOUND: job %s height %llu hash %s (worker %s) -> %s",
          j->id, (unsigned long long)j->height, bhx,
          c && c->wk ? c->wk->label : "-", accepted ? "accepted" : "not accepted");

    if (!accepted) save_rejected_block(j, c, hex);
    free(hex);
}

// ---------------------------------------------------------------- share queue

typedef struct {
    job_t *job;      // ref'd
    conn_t *conn;    // ref'd
    char rid[128];
    uint8_t en1[EN1_SZ];
    uint8_t en2[EN2_MAX];
    int en2sz;
    uint32_t ntime, nonce;
    double diff, prev_diff;
} item_t;

typedef struct {
    item_t *buf;
    int cap, head, tail, count;
    pthread_mutex_t lock;
    pthread_cond_t cv;
    int shutdown;
} squeue_t;

static squeue_t g_sq;

static int sq_init(int cap)
{
    if (cap < 64) cap = 64;
    int c = 64;
    while (c < cap) c *= 2;
    g_sq.cap = c;
    g_sq.buf = (item_t *)calloc((size_t)c, sizeof(item_t));
    if (!g_sq.buf) return -1;
    pthread_mutex_init(&g_sq.lock, NULL);
    pthread_cond_init(&g_sq.cv, NULL);
    return 0;
}

static int sq_push(item_t *it)
{
    pthread_mutex_lock(&g_sq.lock);
    if (g_sq.count == g_sq.cap) {
        pthread_mutex_unlock(&g_sq.lock);
        return -1;
    }
    g_sq.buf[g_sq.tail] = *it;
    g_sq.tail = (g_sq.tail + 1) % g_sq.cap;
    g_sq.count++;
    pthread_cond_signal(&g_sq.cv);
    pthread_mutex_unlock(&g_sq.lock);
    return 0;
}

static int sq_pop(item_t *it)
{
    pthread_mutex_lock(&g_sq.lock);
    while (g_sq.count == 0 && !g_sq.shutdown)
        pthread_cond_wait(&g_sq.cv, &g_sq.lock);
    if (g_sq.count == 0) {
        pthread_mutex_unlock(&g_sq.lock);
        return -1;
    }
    *it = g_sq.buf[g_sq.head];
    g_sq.head = (g_sq.head + 1) % g_sq.cap;
    g_sq.count--;
    pthread_mutex_unlock(&g_sq.lock);
    return 0;
}

// ---------------------------------------------------------------- verifier

static atomic_ullong g_checks = 0;
static atomic_ullong g_check_ns = 0;

static void verify_one(item_t *it, uint8_t *pad)
{
    job_t *j = it->job;
    conn_t *c = it->conn;

    // Stale check first: the job is stale when the current job has a different
    // prevhash (a same-prev template refresh is NOT stale). Stale shares skip
    // hashing and de-dup; only the stale counter moves.
    {
        int stale = 0;
        pthread_mutex_lock(&g_joblock);
        stale = (g_cur != NULL && j != g_cur && memcmp(j->prev, g_cur->prev, 32) != 0);
        pthread_mutex_unlock(&g_joblock);
        if (stale) {
            worker_inc(c->wk, "stale");
            conn_reply_err(c, it->rid, 21, "stale job");
            job_unref(j);
            conn_unref(c);
            return;
        }
    }

    uint8_t cb[96 + 4 + EN2_MAX + 512];
    size_t n = 0;
    memcpy(cb + n, j->cb1, j->cb1_len); n += j->cb1_len;
    memcpy(cb + n, it->en1, EN1_SZ); n += EN1_SZ;
    memcpy(cb + n, it->en2, (size_t)it->en2sz); n += (size_t)it->en2sz;
    memcpy(cb + n, j->cb2, j->cb2_len); n += j->cb2_len;
    uint8_t txid[32];
    sha256d(cb, n, txid);
    uint8_t merkle[32];
    fold_root(txid, j->branch, j->branch_depth, merkle);
    uint8_t hdr[80];
    put_le32(hdr, j->version);
    memcpy(hdr + 4, j->prev, 32);
    memcpy(hdr + 36, merkle, 32);
    put_le32(hdr + 68, it->ntime);
    put_le32(hdr + 72, j->nbits);
    put_le32(hdr + 76, it->nonce);

    uint8_t digest[32];
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    mercahash2_hash(hdr, pad, digest);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t ns = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ull + (uint64_t)(t1.tv_nsec - t0.tv_nsec);
    atomic_fetch_add_explicit(&g_checks, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_check_ns, ns, memory_order_relaxed);

    u256 tc, tp;
    u256_share_target(it->diff, &tc);
    u256_share_target(it->prev_diff, &tp);
    uint8_t tcb[32], tpb[32];
    u256_to_le_bytes(&tc, tcb);
    u256_to_le_bytes(&tp, tpb);
    int valid = u256_leq_bytes(digest, tcb) ||
                (it->prev_diff > 0 && u256_leq_bytes(digest, tpb));
    if (!valid) {
        worker_inc(c->wk, "invalid");
        conn_reply_err(c, it->rid, 23, "low difficulty");
        job_unref(j);
        conn_unref(c);
        return;
    }

    int dup = seen_add(j->seen, it->en1, it->en2, it->en2sz, it->ntime, it->nonce);
    if (dup == 0) {
        worker_inc(c->wk, "dup");
        conn_reply_err(c, it->rid, 22, "duplicate share");
        job_unref(j);
        conn_unref(c);
        return;
    }

    // Valid share.
    worker_add_share(c->wk, it->diff);
    atomic_fetch_add_explicit(&c->vd_shares, 1, memory_order_relaxed);

    if (u256_leq_bytes(digest, j->net_target)) {
        int submit = 0;
        pthread_mutex_lock(&g_joblock);
        if (g_cur && memcmp(j->prev, g_cur->prev, 32) == 0) submit = 1; // any job on the current tip is still a valid block
        pthread_mutex_unlock(&g_joblock);
        if (submit)
            submit_block2(j, c, it->en1, it->en2, it->en2sz, it->ntime, it->nonce, merkle);
        else
            worker_inc(c->wk, "stale");
    }

    conn_reply(c, it->rid, "true");
    job_unref(j);
    conn_unref(c);
}

static void *verifier_thread(void *arg)
{
    (void)arg;
    uint8_t *pad = (uint8_t *)malloc(MERCA2_SCRATCHPAD_BYTES);
    if (!pad) return NULL;
    item_t it;
    while (sq_pop(&it) == 0)
        verify_one(&it, pad);
    free(pad);
    return NULL;
}

// ---------------------------------------------------------------- variable difficulty

static const int VDW[] = {1, 3, 10, 30, 60, 240, 0};
static const double VDT[] = {1.0, 0.5, 0.25, 0.15, 0.10, 0.05, 0.05};
#define VDW_N (int)(sizeof VDW / sizeof VDW[0])

// Per-connection variable difficulty, matching Hoosat's windowed ladder:
// windows {1,3,10,30,60,240,0} minutes with tolerances {1,.5,.25,.15,.10,.05,.05},
// evaluated every 5 s (called from tick). Any adjustment restarts the ladder at
// window 0; a clean job push also restarts it (see push_job).
static void vardiff_eval(conn_t *c)
{
    if (!cfg.var_diff) return;
    if (!c->authorized || !c->subscribed || c->fixed || c->dead) return;
    if (c->vd_t0 == 0) return; // tracker not (re)started

    time_t now = time(NULL);
    double duration = (double)(now - c->vd_t0) / 60.0; // minutes
    if (duration <= 0) return;
    int shares = (int)atomic_load_explicit(&c->vd_shares, memory_order_relaxed);
    double share_rate = (double)shares / duration;
    double ratio = share_rate / cfg.shares_per_min;
    int widx = c->vd_widx < VDW_N ? c->vd_widx : VDW_N - 1;
    int window = VDW[widx];
    double tol = VDT[widx];
    double ndiff = c->diff;
    int changed = 0;

    if (window == 0) {
        // Final stage: steady-state tolerance.
        if (fabs(1.0 - ratio) >= tol) { ndiff = c->diff * ratio; changed = 1; }
    } else {
        // 1. Any previously cleared window whose tolerance is now breached.
        for (int i = 1; i < widx && !changed; i++)
            if (fabs(1.0 - ratio) >= VDT[i]) { ndiff = c->diff * ratio; changed = 1; }
        // 2. Current window upper bound: too many shares already.
        if (!changed && (double)shares >= (double)window * cfg.shares_per_min * (1.0 + tol)) {
            ndiff = c->diff * ratio;
            changed = 1;
        }
        // 3. Window elapsed: lower bound, or clear the window.
        if (!changed && duration >= (double)window) {
            if ((double)shares <= (double)window * cfg.shares_per_min * (1.0 - tol)) {
                ndiff = c->diff * (ratio > 0.1 ? ratio : 0.1);
                changed = 1;
            } else {
                c->vd_widx++;
            }
        }
    }

    if (!changed) return;
    c->prev_diff = c->diff;
    c->diff = ndiff;
    if (c->diff < cfg.min_share_diff) c->diff = cfg.min_share_diff;
    if (c->diff > 1e6) c->diff = 1e6;
    // Restart the ladder at window 0.
    c->vd_widx = 0;
    c->vd_t0 = now;
    atomic_store_explicit(&c->vd_shares, 0, memory_order_relaxed);

    char line[256];
    snprintf(line, sizeof line,
             "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}\n", c->diff);
    pthread_mutex_lock(&c->wlock);
    conn_send_nolock(c, line);
    pthread_mutex_unlock(&c->wlock);
    logf_("vardiff: worker %s diff %.9e (rate %.2f/min, ratio %.2f)",
          c->worker[0] ? c->worker : "-", c->diff, share_rate, ratio);
}

// ---------------------------------------------------------------- handlers

static void handle_subscribe(conn_t *c, const char *rid)
{
    uint8_t r[EN1_SZ];
    if (getrandom(r, EN1_SZ, 0) != (ssize_t)EN1_SZ)
        for (int i = 0; i < EN1_SZ; i++) r[i] = (uint8_t)(rand() & 0xff);
    memcpy(c->en1, r, EN1_SZ);
    bin2hex(c->en1, EN1_SZ, c->en1hex);
    c->subscribed = 1;
    c->last_any = time(NULL);
    c->vd_t0 = time(NULL);
    c->vd_widx = 0;
    atomic_store_explicit(&c->vd_shares, 0, memory_order_relaxed);
    // Nested result: [ [subscriptions], "<en1hex>", <en2sz> ]. The miner reads res[1]
    // as the extranonce1 hex string and res[2] as the extranonce2 size (bytes).
    char line[512];
    snprintf(line, sizeof line,
             "{\"id\":%s,\"result\":[[[\"mining.set_difficulty\",\"mca\"],[\"mining.notify\",\"mca\"]],"
             "\"%s\",%d],\"error\":null}\n",
             rid, c->en1hex, cfg.en2sz);
    conn_send(c, line);
    logf_("worker %s: subscribed (en1 %s)", c->worker[0] ? c->worker : "-", c->en1hex);

    pthread_mutex_lock(&g_joblock);
    if (g_cur) push_job(g_cur, 1, 1, c);
    pthread_mutex_unlock(&g_joblock);
}

static void handle_authorize(conn_t *c, const char *rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *u = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    jnode *pw = p && p->t == JN_ARR ? jn_at(p, 1) : NULL;
    if (!u || u->t != JN_STR || !u->s || !u->s[0]) {
        werr_add(c->wallet[0] ? c->wallet : "-", "unauthorized");
        conn_reply_err(c, rid, 24, "unauthorized: empty user");
        return;
    }
    // Password is strictly "x"/"X" or "d=<number>"; anything else is unauthorized.
    int pwok = 0;
    double pwdiff = 0;
    if (pw && pw->t == JN_STR && pw->s) {
        const char *s = pw->s;
        if (!strcmp(s, "x") || !strcmp(s, "X")) pwok = 1;
        else if (s[0] == 'd' && s[1] == '=') {
            const char *n = s + 2;
            if (*n) {
                char *end;
                pwdiff = strtod(n, &end);
                if (*end == 0 && pwdiff > 0) pwok = 1;
            }
        }
    }
    // Any other password (empty, missing, a miner's default) is accepted too: a solo bridge has nothing to
    // protect with it, and miners send all kinds of defaults. Only a well-formed "d=<number>" sets a fixed difficulty.
    (void)pwok;
    // Sanitize the username into the worker + wallet fields.
    size_t n = strlen(u->s);
    if (n >= sizeof c->worker) n = sizeof c->worker - 1;
    for (size_t i = 0; i < n; i++) {
        char ch = u->s[i];
        c->worker[i] = (isalnum((unsigned char)ch) || ch == '.' || ch == '_' || ch == '-') ? ch : '_';
    }
    c->worker[n] = 0;
    worker_split(c->worker, c->worker, sizeof c->worker, c->wallet, sizeof c->wallet);
    c->authorized = 1;
    if (pwdiff > 0) {
        c->prev_diff = c->diff;
        c->diff = pwdiff < cfg.min_share_diff ? cfg.min_share_diff : pwdiff;
        c->fixed = 1;
    }
    c->wk = worker_get(c->worker);
    if (c->wk) {
        pthread_mutex_lock(&g_wkl);
        c->wk->ip = c->ip;
        c->wk->diff = c->diff;
        pthread_mutex_unlock(&g_wkl);
    }
    conn_reply(c, rid, "true");
    logf_("worker %s: authorized", c->worker);

    pthread_mutex_lock(&g_joblock);
    if (g_cur) push_job(g_cur, 1, 1, c);
    pthread_mutex_unlock(&g_joblock);
}

static void handle_submit(conn_t *c, const char *rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *a0 = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    jnode *a1 = p && p->t == JN_ARR ? jn_at(p, 1) : NULL;
    jnode *a2 = p && p->t == JN_ARR ? jn_at(p, 2) : NULL;
    jnode *a3 = p && p->t == JN_ARR ? jn_at(p, 3) : NULL;
    jnode *a4 = p && p->t == JN_ARR ? jn_at(p, 4) : NULL;
    if (!a0 || !a1 || !a2 || !a3 || !a4 ||
        a0->t != JN_STR || a1->t != JN_STR || a2->t != JN_STR ||
        a3->t != JN_STR || a4->t != JN_STR) {
        werr_add(c->wallet[0] ? c->wallet : "-", "malformed");
        conn_reply_err(c, rid, 20, "malformed submit");
        return;
    }
    if (!c->subscribed) {
        werr_add(c->wallet[0] ? c->wallet : "-", "not_subscribed");
        conn_reply_err(c, rid, 25, "not subscribed");
        return;
    }
    if (!c->authorized) {
        werr_add(c->wallet[0] ? c->wallet : "-", "unauthorized");
        conn_reply_err(c, rid, 24, "unauthorized");
        return;
    }
    if (strlen(a1->s) != 16 || strlen(a2->s) != (size_t)(2 * cfg.en2sz) ||
        strlen(a3->s) > 8 || strlen(a4->s) > 8) {
        werr_add(c->wallet[0] ? c->wallet : "-", "malformed");
        conn_reply_err(c, rid, 20, "malformed submit");
        return;
    }
    uint8_t en2[EN2_MAX];
    if (hex2bin(a2->s, en2, cfg.en2sz)) {
        werr_add(c->wallet[0] ? c->wallet : "-", "malformed");
        conn_reply_err(c, rid, 20, "malformed submit");
        return;
    }
    char *end;
    unsigned long nt_ul = strtoul(a3->s, &end, 16);
    if (*end) { conn_reply_err(c, rid, 20, "malformed submit"); return; }
    unsigned long nc_ul = strtoul(a4->s, &end, 16);
    if (*end) { conn_reply_err(c, rid, 20, "malformed submit"); return; }
    uint32_t ntime = (uint32_t)nt_ul;
    uint32_t nonce = (uint32_t)nc_ul;

    pthread_mutex_lock(&g_joblock);
    job_t *j = NULL;
    if (g_cur && !strcmp(g_cur->id, a1->s)) j = g_cur;
    else if (g_prev && !strcmp(g_prev->id, a1->s)) j = g_prev;
    if (j) job_ref(j);
    pthread_mutex_unlock(&g_joblock);
    if (!j) {
        conn_reply_err(c, rid, 21, "stale job");
        return;
    }
    time_t now = time(NULL);
    if ((uint64_t)ntime < j->mintime || (uint64_t)ntime > (uint64_t)now + 7200) {
        conn_reply_err(c, rid, 21, "stale ntime");
        job_unref(j);
        return;
    }

    item_t it;
    memset(&it, 0, sizeof it);
    it.job = j;
    it.conn = conn_ref(c);
    snprintf(it.rid, sizeof it.rid, "%s", rid);
    memcpy(it.en1, c->en1, EN1_SZ);
    memcpy(it.en2, en2, (size_t)cfg.en2sz);
    it.en2sz = cfg.en2sz;
    it.ntime = ntime;
    it.nonce = nonce;
    it.diff = c->diff;
    it.prev_diff = c->prev_diff;

    if (sq_push(&it) < 0) {
        werr_add(c->wallet[0] ? c->wallet : "-", "queue_full");
        conn_reply_err(c, rid, 20, "share queue full");
        job_unref(j);
        conn_unref(it.conn);
        return;
    }
    // Reply is sent by the verifier after verification.
}

// Tell the miner the effective share difficulty (kept in sync on every change,
// so a reference miner always knows the target it must meet).
static void push_diff(conn_t *c)
{
    char line[128];
    snprintf(line, sizeof line,
             "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}\n", c->diff);
    pthread_mutex_lock(&c->wlock);
    conn_send_nolock(c, line);
    pthread_mutex_unlock(&c->wlock);
}

static void handle_suggest_difficulty(conn_t *c, const char *rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *v = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    double n = (v && v->t == JN_NUM && v->s) ? strtod(v->s, NULL) : 0;
    if (n > 0) {
        c->prev_diff = c->diff;
        c->diff = n < cfg.min_share_diff ? cfg.min_share_diff : n;
        c->fixed = 1;
        push_diff(c);
    }
    conn_reply(c, rid, "null");
}

static void handle_kobold_set_difficulty(conn_t *c, const char *rid, jnode *root)
{
    // Kobold dialect: the miner sends mining.set_difficulty [attempts] as a request;
    // the pool converts attempts -> diff = attempts / 2^32.
    jnode *p = jn_get(root, "params");
    jnode *v = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    double attempts = (v && v->t == JN_NUM && v->s) ? strtod(v->s, NULL) : 0;
    double n = attempts / 4294967296.0;
    if (n > 0) {
        c->prev_diff = c->diff;
        c->diff = n < cfg.min_share_diff ? cfg.min_share_diff : n;
        c->fixed = 1;
        push_diff(c);
    }
    conn_reply(c, rid, "null");
}

static void handle_configure(conn_t *c, const char *rid)
{
    conn_reply(c, rid, "{}");
}

// Returns 1 if the connection should be closed after processing this object.
static int handle_object(conn_t *c, const char *obj)
{
    jnode root;
    if (jn_parse(obj, &root)) {
        werr_add(c->wallet[0] ? c->wallet : "-", "bad_json");
        return 1; // malformed stream: close
    }
    jnode *id = jn_get(&root, "id");
    char rid[128];
    id_to_str(id, rid, sizeof rid);
    jnode *m = jn_get(&root, "method");
    if (m && m->t == JN_STR) {
        if (!strcmp(m->s, "mining.subscribe")) handle_subscribe(c, rid);
        else if (!strcmp(m->s, "mining.authorize")) handle_authorize(c, rid, &root);
        else if (!strcmp(m->s, "mining.submit")) handle_submit(c, rid, &root);
        else if (!strcmp(m->s, "mining.suggest_difficulty")) handle_suggest_difficulty(c, rid, &root);
        else if (!strcmp(m->s, "mining.set_difficulty")) handle_kobold_set_difficulty(c, rid, &root);
        else if (!strcmp(m->s, "mining.configure")) handle_configure(c, rid);
        else if (!strcmp(m->s, "mining.extranonce.subscribe"))
            conn_reply_err(c, rid, 20, "not supported");
        else
            conn_reply_err(c, rid, 20, "unknown method");
    }
    jn_free_root(&root);
    return 0;
}

// ---------------------------------------------------------------- connection read

// Append to the read buffer; returns -1 on overflow.
static int conn_rbuf_append(conn_t *c, const uint8_t *p, size_t n)
{
    if (c->rlen + n > RBUF_CAP) return -1;
    memcpy(c->rbuf + c->rlen, p, n);
    c->rlen += n;
    return 0;
}

// Extract the next complete top-level JSON object. Returns 1 (object in out),
// 0 (none complete yet), or -1 (object does not fit in outcap).
static int conn_rbuf_next(conn_t *c, char *out, size_t outcap, size_t *outlen)
{
    int depth = 0, in_str = 0, esc = 0, started = 0;
    size_t obj_start = 0;
    for (size_t i = 0; i < c->rlen; i++) {
        char ch = (char)c->rbuf[i];
        if (in_str) {
            if (esc) esc = 0;
            else if (ch == '\\') esc = 1;
            else if (ch == '"') in_str = 0;
            continue;
        }
        if (ch == '"') in_str = 1;
        else if (ch == '{') {
            if (!started) { obj_start = i; started = 1; }
            depth++;
        } else if (ch == '}') {
            if (!started) continue;
            depth--;
            if (depth == 0) {
                size_t o = i + 1 - obj_start;
                if (o + 1 > outcap) return -1;
                memcpy(out, c->rbuf + obj_start, o);
                out[o] = 0;
                *outlen = o;
                size_t next = i + 1;
                while (next < c->rlen && (char)c->rbuf[next] != '{') next++;
                memmove(c->rbuf, c->rbuf + next, c->rlen - next);
                c->rlen -= next;
                return 1;
            }
        }
    }
    return 0;
}

// Returns 1 if the connection should be closed.
static int conn_read(conn_t *c)
{
    uint8_t tmp[16384];
    int k = recv(c->fd, tmp, sizeof tmp, 0);
    if (k < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0; // non-blocking: no data yet
        return 1; // error
    }
    if (k == 0) return 1; // peer closed
    c->last_rx = time(NULL);
    c->last_any = time(NULL);
    if (conn_rbuf_append(c, tmp, (size_t)k) < 0) {
        logf_("worker %s: input buffer overflow, closing", c->worker[0] ? c->worker : "-");
        return 1;
    }

    // The buffer must start with '{' (whitespace in between is tolerated). Any
    // other leading byte is a protocol violation: close the connection.
    size_t i = 0;
    while (i < c->rlen) {
        char ch = (char)c->rbuf[i];
        if (ch == '{') break;
        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') {
            logf_("worker %s: non-JSON input, closing", c->worker[0] ? c->worker : "-");
            return 1;
        }
        i++;
    }
    if (c->rlen > 0 && i == c->rlen) {
        // Only whitespace (a line ending sent on its own after a message): nothing is pending.
        // It used to count as an unfinished message and the miner was closed as stalled 60 s later.
        c->rlen = 0;
        c->partial_since = 0;
        return 0;
    }
    if (i > 0) {
        memmove(c->rbuf, c->rbuf + i, c->rlen - i);
        c->rlen -= i;
        c->partial_since = 0;
    }
    char obj[OBJ_CAP + 1];
    size_t olen = 0;
    for (;;) {
        int r = conn_rbuf_next(c, obj, sizeof obj, &olen);
        if (r < 0) {
            logf_("worker %s: object too large, closing", c->worker[0] ? c->worker : "-");
            return 1;
        }
        if (r == 0) break;
        if (handle_object(c, obj)) return 1;
    }
    if (c->rlen > 0 && c->partial_since == 0) c->partial_since = time(NULL);
    if (c->rlen == 0) c->partial_since = 0;
    return 0;
}

// ---------------------------------------------------------------- connections: accept / close

// Per-IP connection cap (refused before the socket is even adopted).
static void conn_accept(int fd, const struct sockaddr_in *sa)
{
    int n = 0;
    pthread_mutex_lock(&g_conl_lock);
    for (conn_t *c = g_conl; c; c = c->next)
        if (c->ip == sa->sin_addr.s_addr) n++;
    int over = n >= cfg.max_conns_per_ip;
    pthread_mutex_unlock(&g_conl_lock);
    char ip[32];
    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof ip);
    if (over) {
        logf_("IP %s: per-IP connection cap (%d) reached, refusing", ip, n);
        close(fd);
        return;
    }
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    conn_t *c = conn_new(fd, sa->sin_addr.s_addr);
    if (!c) { close(fd); return; }
    logf_("worker connection from %s (%d total)", ip, g_conncount);
}

// Marks a connection dead (reaped on the next tick, after in-flight verifier
// items have released their refs).
static void close_conn(conn_t *c)
{
    c->dead = 1;
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

// ---------------------------------------------------------------- job publishing

// Network difficulty from compact bits, in the same unit as share difficulty
// (u256_share_target: difficulty 1 = target 0xffff * 2^208 = 2^32 hashes on
// average), so a share of difficulty d is d / network difficulty of a block.
// target = mant * 256^(exp - 3) (see u256_set_compact), so
// d = (0xffff / mant) * 2^(208 - 8 * (exp - 3)). 0x1d00ffff -> 1.0.
static double nbits_to_diff(uint32_t nbits)
{
    int exp = (int)(nbits >> 24);
    uint32_t mant = nbits & 0x007fffffu;
    if (mant == 0) return 0.0;
    return ldexp(65535.0 / (double)mant, 208 - 8 * (exp - 3));
}

// Promotes a freshly polled template job to g_cur; the old g_cur becomes g_prev
// and the job two steps back is released. j's single ref is transferred to
// g_cur. Caller holds g_joblock.
static void publish_job(job_t *j)
{
    job_t *two_back = g_prev;
    g_prev = g_cur;
    g_cur = j;
    if (two_back) job_unref(two_back);
    atomic_store_explicit(&g_last_notify, (unsigned long long)time(NULL), memory_order_relaxed);
    if (j->height > 1)
        atomic_store_explicit(&g_net_height, j->height - 1, memory_order_relaxed);
    pthread_mutex_lock(&g_statl);
    g_net_diff = nbits_to_diff(j->nbits);
    pthread_mutex_unlock(&g_statl);
    push_job(j, 1, 1, NULL);
    logf_("job %s published (height %llu, %d txs)",
          j->id, (unsigned long long)j->height, j->ntx);
}

// ---------------------------------------------------------------- stats / status

static time_t g_start = 0;

// H/s with an SI suffix (input: H/s). Follows Hoosat's
// stringifyHashrate (which takes GH/s and formats the same way).
static void hash_str(double hps, char *out, size_t cap)
{
    static const char *U[] = { "", "k", "M", "G", "T", "P", "E", "Z", "Y" };
    double g = hps / 1e9;
    double hr;
    int u;
    if (g * 1e6 < 1)      { hr = g * 1e9; u = 0; }
    else if (g * 1e3 < 1) { hr = g * 1e6; u = 1; }
    else if (g < 1)       { hr = g * 1e3; u = 2; }
    else {
        hr = g;
        u = 3;
        while (hr >= 1000.0 && u < 8) { hr /= 1000.0; u++; }
    }
    snprintf(out, cap, "%0.2f %sH/s", hr, U[u]);
}

// Go time.Duration style: 1h2m3s (leading zero units dropped).
static void uptime_str(time_t secs, char *out, size_t cap)
{
    if (secs < 0) secs = 0;
    int d = (int)(secs / 86400);
    int h = (int)((secs % 86400) / 3600);
    int m = (int)((secs % 3600) / 60);
    int s = (int)(secs % 60);
    if (d)           snprintf(out, cap, "%dd%dh%dm", d, h, m);
    else if (h)      snprintf(out, cap, "%dh%dm%ds", h, m, s);
    else if (m)      snprintf(out, cap, "%dm%ds", m, s);
    else             snprintf(out, cap, "%ds", s);
}

// H/s over the trailing `minutes` of the per-minute work ring.
static double worker_rate_win(const worker_t *w, uint32_t nowmin, int minutes, double secs)
{
    double tot = 0;
    for (int i = 0; i < 1440; i++) {
        if (!w->w24[i].t) continue;
        if (nowmin - w->w24[i].t < (uint32_t)minutes) tot += w->w24[i].work;
    }
    return secs > 0 ? tot / secs : 0;
}

// Hoosat-compatible work table (stdout when print_stats, log file when
// log_stats). Column 1 is the all-time average (diff_acc * 2^32 / uptime).
static void print_stats(void)
{
    time_t now = time(NULL);
    worker_t *wks[2048];
    int nw = 0;
    pthread_mutex_lock(&g_wkl);
    for (worker_t *w = g_wk; w && nw < 2048; w = w->next) wks[nw++] = w;
    pthread_mutex_unlock(&g_wkl);

    for (int i = 1; i < nw; i++)
        for (int j = i; j > 0 && strcmp(wks[j - 1]->label, wks[j]->label) > 0; j--) {
            worker_t *t = wks[j - 1];
            wks[j - 1] = wks[j];
            wks[j] = t;
        }

    uint32_t nowmin = (uint32_t)(now / 60);
    size_t capsz = (size_t)2048 * 192 + 4096;
    char *out = (char *)malloc(capsz);
    if (!out) return;
    size_t n = 0;

    #define APPEND(...) do { \
        if (n < capsz) { \
            int rn = snprintf(out + n, capsz - n, __VA_ARGS__); \
            if (rn > 0) { n += (size_t)rn; if (n > capsz) n = capsz; } \
        } \
    } while (0)

    // Layout: the summary first (what the bridge and the network are doing, what to expect, blocks), then one
    // row per rig and a totals row. One unit for the whole table, named once in the heading; numbers are
    // right-aligned with the same decimals down a column; a "!" is printed only where a row needs a look.
    double net_rate, net_diff;
    pthread_mutex_lock(&g_statl);
    net_rate = g_net_rate;
    net_diff = g_net_diff;
    pthread_mutex_unlock(&g_statl);

    // pass 1: totals (rigs and the miners' dev fee logins), to choose the unit
    double t10 = 0, t1 = 0, t24 = 0, f10 = 0, f1 = 0, f24 = 0, exp_blk = 0;
    uint64_t ta = 0, tst = 0, tin = 0, tb = 0, fa = 0, fst = 0, fin = 0, fb = 0;
    int nrig = 0, nfee = 0;
    time_t last_blk = 0, fee_last = 0;
    char last_who[32] = "";
    double *r10 = (double *)calloc((size_t)nw + 1, sizeof(double) * 3);
    if (!r10) { free(out); return; }
    double *r1 = r10 + nw, *r24 = r10 + 2 * (size_t)nw; // three arrays in one block
    for (int i = 0; i < nw; i++) {
        worker_t *w = wks[i];
        char nm[32];
        worker_show(w->label, nm, sizeof nm);
        double age = (double)(now - w->t_start);
        if (age < 60) age = 60;
        r10[i] = worker_rate_win(w, nowmin, 10, age < 600 ? age : 600.0);
        r1[i] = worker_rate_win(w, nowmin, 60, age < 3600 ? age : 3600.0);
        r24[i] = worker_rate_win(w, nowmin, 1440, age < 86400 ? age : 86400.0);
        exp_blk += w->exp_blk;
        if (w->last_block > last_blk) {
            last_blk = w->last_block;
            snprintf(last_who, sizeof last_who, "%s", nm);
        }
        if (now - w->last_active > 86400) continue; // gone for a day: off the table
        if (!strncmp(nm, "devfee-", 7)) {
            nfee++;
            f10 += r10[i]; f1 += r1[i]; f24 += r24[i];
            fa += w->acc; fst += w->stale + w->dup; fin += w->invalid; fb += w->blocks;
            if (w->last_active > fee_last) fee_last = w->last_active;
        } else {
            if (now - w->last_active <= 600) nrig++;
            t10 += r10[i]; t1 += r1[i]; t24 += r24[i];
            ta += w->acc; tst += w->stale + w->dup; tin += w->invalid; tb += w->blocks;
        }
    }
    double all1 = t1 + f1, top = t10 + f10 > all1 ? t10 + f10 : all1;
    const char *unit = top >= 1e9 ? "GH/s" : top >= 1e6 ? "MH/s" : top >= 1e3 ? "kH/s" : "H/s";
    double div = top >= 1e9 ? 1e9 : top >= 1e6 ? 1e6 : top >= 1e3 ? 1e3 : 1.0;
    char s1[64], s2[64], s3[64];

    // summary
    uptime_str(g_start ? now - g_start : 0, s1, sizeof s1);
    hash_str(all1, s2, sizeof s2);
    APPEND("\nmercabridge %s | up %s | height %llu | %d rig%s online | %s over 1 h", MB_VER, s1,
           (unsigned long long)atomic_load_explicit(&g_net_height, memory_order_relaxed), nrig, nrig == 1 ? "" : "s", s2);
    if (net_rate > 0) APPEND(" | %.1f%% of the network", 100.0 * all1 / net_rate);
    APPEND("\n\n");
    hash_str(net_rate, s1, sizeof s1);
    APPEND("Network   %s | difficulty %.6g", s1, net_diff);
    if (net_rate > 0 && net_diff > 0) {
        uptime_str((time_t)(net_diff * 4294967296.0 / net_rate), s2, sizeof s2);
        APPEND(" | a block about every %s", s2);
    }
    APPEND("\n");
    if (all1 > 0 && net_diff > 0) {
        uptime_str((time_t)(net_diff * 4294967296.0 / all1), s2, sizeof s2);
        APPEND("Expected  a block about every %s at the 1 h rate | %.1f expected since the start, %llu found\n", s2, exp_blk,
               (unsigned long long)(tb + fb));
    } else {
        APPEND("Expected  no estimate yet (no shares in the last hour)\n");
    }
    {
        uint64_t rd = 0, ri = 0, ro = 0;
        char oth[512] = "";
        pthread_mutex_lock(&g_rejl);
        rd = g_rej_dup; ri = g_rej_inconcl;
        for (int i = 0; i < 16; i++) {
            if (!g_rej_other[i].n) continue;
            ro += g_rej_other[i].n;
            size_t ol = strlen(oth);
            snprintf(oth + ol, sizeof oth - ol, ", %.47s %llu", g_rej_other[i].reason, (unsigned long long)g_rej_other[i].n);
        }
        pthread_mutex_unlock(&g_rejl);
        APPEND("Blocks    found %llu | refused by the node %llu", (unsigned long long)(tb + fb), (unsigned long long)(rd + ri + ro));
        if (rd + ri + ro) APPEND(" (duplicate %llu, inconclusive %llu%s)  !", (unsigned long long)rd, (unsigned long long)ri, oth);
        if (last_blk) {
            uptime_str(now - last_blk, s2, sizeof s2);
            APPEND(" | last one %s ago by %s", s2, last_who);
        }
        APPEND("\n");
        if (cfg.show_address) APPEND("Payout    %s\n", cfg.payout_address);
    }

    // rigs
    snprintf(s1, sizeof s1, "%s 10m", unit);
    APPEND("\n%-16s%10s%9s%9s%11s%7s%9s%8s%12s%9s\n", "Rig", s1, "1h", "24h", "Accepted", "Stale", "Invalid", "Blocks",
           "Last share", "Online");
    for (int i = 0; i < nw; i++) {
        worker_t *w = wks[i];
        char nm[32];
        worker_show(w->label, nm, sizeof nm);
        if (now - w->last_active > 86400 || !strncmp(nm, "devfee-", 7)) continue;
        uptime_str(now - w->last_active, s2, sizeof s2);
        uptime_str(now - w->t_start, s3, sizeof s3);
        int quiet = now - w->last_active > 120, bad = w->invalid * 100 > w->acc + w->invalid;
        APPEND("%-16.16s%10.2f%9.2f%9.2f%11llu%7llu%9llu%8llu%12s%9s%s\n", nm, r10[i] / div, r1[i] / div, r24[i] / div,
               (unsigned long long)w->acc, (unsigned long long)(w->stale + w->dup), (unsigned long long)w->invalid,
               (unsigned long long)w->blocks, s2, s3, quiet ? "  ! no shares" : bad ? "  ! invalid shares" : "");
    }
    if (nfee) {
        uptime_str(now - fee_last, s2, sizeof s2);
        APPEND("%-16.16s%10.2f%9.2f%9.2f%11llu%7llu%9llu%8llu%12s%9s%s\n", "Miner dev fee", f10 / div, f1 / div, f24 / div,
               (unsigned long long)fa, (unsigned long long)fst, (unsigned long long)fin, (unsigned long long)fb, s2, "",
               fin * 100 > fa + fin ? "  ! invalid shares" : "");
    }
    APPEND("%-16.16s%10.2f%9.2f%9.2f%11llu%7llu%9llu%8llu\n", "All", (t10 + f10) / div, (t1 + f1) / div, (t24 + f24) / div,
           (unsigned long long)(ta + fa), (unsigned long long)(tst + fst), (unsigned long long)(tin + fin),
           (unsigned long long)(tb + fb));
    free(r10);

    if (cfg.print_stats) {
        fputs(out, stdout);
        fflush(stdout);
    }
    if (cfg.log_stats && g_logf) {
        fputs(out, g_logf);
        fflush(g_logf);
    }
    free(out);
    #undef APPEND
}

// Per-connection vardiff state (log file only).
static void vardiff_stats(void)
{
    char out[16384];
    size_t n = 0;
    #define VAPPEND(...) do { \
        if (n < sizeof out) { \
            int rn = snprintf(out + n, sizeof out - n, __VA_ARGS__); \
            if (rn > 0) { n += (size_t)rn; if (n > sizeof out) n = sizeof out; } \
        } \
    } while (0)
    VAPPEND("\n=== vardiff ===================================================================\n\n");
    VAPPEND("  worker name  |    diff     |  window  |  elapsed   |    shares   |   rate    \n");
    VAPPEND("-------------------------------------------------------------------------------\n");
    time_t now = time(NULL);
    conn_t *list[256];
    int nl = 0;
    pthread_mutex_lock(&g_conl_lock);
    for (conn_t *c = g_conl; c && nl < 256; c = c->next)
        if (!c->dead && c->authorized && c->subscribed && c->vd_t0) list[nl++] = c;
    pthread_mutex_unlock(&g_conl_lock);
    for (int i = 0; i < nl; i++) {
        conn_t *c = list[i];
        int widx = c->vd_widx < VDW_N ? c->vd_widx : VDW_N - 1;
        double dur = (double)(now - c->vd_t0) / 60.0;
        int shares = (int)atomic_load_explicit(&c->vd_shares, memory_order_relaxed);
        VAPPEND(" %-14.14s| %11.6g | %8d | %10.2f | %11d | %9.2f\n",
                worker_show(c->worker, (char[15]){0}, 15), c->diff, VDW[widx], dur, shares,
                dur > 0 ? (double)shares / dur : 0.0);
    }
    VAPPEND("\n\n======================================================== mca_bridge_%s ===\n", MB_VER);
    if (g_logf) {
        fwrite(out, 1, n, g_logf);
        fflush(g_logf);
    }
    #undef VAPPEND
}

static void status_line(void)
{
    int nw = 0;
    uint64_t acc = 0, blk = 0;
    pthread_mutex_lock(&g_wkl);
    for (worker_t *w = g_wk; w; w = w->next) {
        nw++;
        acc += w->acc;
        blk += w->blocks;
    }
    pthread_mutex_unlock(&g_wkl);
    char jid[17] = "-";
    uint64_t height = 0;
    pthread_mutex_lock(&g_joblock);
    if (g_cur) {
        memcpy(jid, g_cur->id, 16);
        jid[16] = 0;
        height = g_cur->height;
    }
    pthread_mutex_unlock(&g_joblock);
    uint64_t chk = atomic_load_explicit(&g_checks, memory_order_relaxed);
    unsigned long long ns = atomic_load_explicit(&g_check_ns, memory_order_relaxed);
    logf_("status: conns=%d workers=%d acc=%llu blocks=%llu checks=%llu (%.1f H/s) height=%llu job=%s",
          g_conncount, nw, (unsigned long long)acc, (unsigned long long)blk,
          (unsigned long long)chk, chk ? 1e9 / ((double)ns / (double)chk) : 0.0,
          (unsigned long long)height, jid);
}

// ---------------------------------------------------------------- prometheus

// One text/plain render (no HTTP state), labels {worker, wallet, ip}.
static void prom_render(char *buf, size_t cap, size_t *outn)
{
    *outn = 0;
    #define PROM(...) do { \
        if (*outn < cap) { \
            int rn = snprintf(buf + *outn, cap - *outn, __VA_ARGS__); \
            if (rn > 0) { *outn += (size_t)rn; if (*outn > cap) *outn = cap; } \
        } \
    } while (0)

    PROM("# HELP mca_worker_active Worker is connected and authorized.\n");
    PROM("# TYPE mca_worker_active gauge\n");
    PROM("# HELP mca_valid_shares Valid shares accepted (total).\n");
    PROM("# TYPE mca_valid_shares counter\n");
    PROM("# HELP mca_valid_share_diff Share difficulty accumulated over valid shares.\n");
    PROM("# TYPE mca_valid_share_diff counter\n");
    PROM("# HELP mca_invalid_shares Invalid shares (type: invalid|duplicate|stale).\n");
    PROM("# TYPE mca_invalid_shares counter\n");
    PROM("# HELP mca_blocks_mined Blocks submitted to the node (total).\n");
    PROM("# TYPE mca_blocks_mined counter\n");
    PROM("# HELP mca_blocks_accepted Blocks the node accepted.\n");
    PROM("# TYPE mca_blocks_accepted counter\n");
    PROM("# HELP mca_worker_disconnects Worker disconnects (total).\n");
    PROM("# TYPE mca_worker_disconnects counter\n");
    PROM("# HELP mca_worker_jobs Jobs sent to the worker (total).\n");
    PROM("# TYPE mca_worker_jobs counter\n");
    PROM("# HELP mca_worker_difficulty Difficulty currently set for the worker.\n");
    PROM("# TYPE mca_worker_difficulty gauge\n");
    PROM("# HELP mca_worker_uptime_seconds Seconds since the worker first connected.\n");
    PROM("# TYPE mca_worker_uptime_seconds gauge\n");
    PROM("# HELP mca_checks_total Merkle checks performed (total).\n");
    PROM("# TYPE mca_checks_total counter\n");
    PROM("# HELP mca_estimated_network_hashrate Estimated network hash rate in H/s.\n");
    PROM("# TYPE mca_estimated_network_hashrate gauge\n");
    PROM("# HELP mca_network_difficulty Current network target difficulty.\n");
    PROM("# TYPE mca_network_difficulty gauge\n");
    PROM("# HELP mca_network_block_height Highest block height seen by the bridge.\n");
    PROM("# TYPE mca_network_block_height gauge\n");
    PROM("# HELP mca_errors_total Worker errors by type (unauthorized, malformed, ...).\n");
    PROM("# TYPE mca_errors_total counter\n");
    PROM("# HELP mca_node_block_rejects_total Node block rejections by reason.\n");
    PROM("# TYPE mca_node_block_rejects_total counter\n");

    time_t now = time(NULL);
    pthread_mutex_lock(&g_wkl);
    worker_t *wklist[4096];
    int nwk = 0;
    for (worker_t *w = g_wk; w && nwk < 4096; w = w->next) wklist[nwk++] = w;
    pthread_mutex_unlock(&g_wkl);

    char ip[32];
    for (int i = 0; i < nwk; i++) {
        worker_t *w = wklist[i];
        snprintf(ip, sizeof ip, "%u.%u.%u.%u",
                 (w->ip >> 24) & 255, (w->ip >> 16) & 255, (w->ip >> 8) & 255, w->ip & 255);
        int active = (now - w->last_active <= 60) ? 1 : 0;
        PROM("mca_worker_active{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %d\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, active);
        PROM("mca_valid_shares{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->acc);
        PROM("mca_valid_share_diff{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %.9e\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, w->diff_acc);
        PROM("mca_invalid_shares{worker=\"%s\",wallet=\"%s\",ip=\"%s\",type=\"invalid\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->invalid);
        PROM("mca_invalid_shares{worker=\"%s\",wallet=\"%s\",ip=\"%s\",type=\"duplicate\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->dup);
        PROM("mca_invalid_shares{worker=\"%s\",wallet=\"%s\",ip=\"%s\",type=\"stale\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->stale);
        PROM("mca_blocks_mined{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->blocks);
        PROM("mca_blocks_accepted{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->accepted);
        PROM("mca_worker_disconnects{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->disconnects);
        PROM("mca_worker_jobs{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, (unsigned long long)w->jobs_sent);
        PROM("mca_worker_difficulty{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %.9e\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip, w->diff);
        PROM("mca_worker_uptime_seconds{worker=\"%s\",wallet=\"%s\",ip=\"%s\"} %llu\n",
             w->label, w->wallet[0] ? w->wallet : "-", ip,
             (unsigned long long)(now - w->t_start));
    }
    PROM("mca_checks_total %llu\n", (unsigned long long)atomic_load_explicit(&g_checks, memory_order_relaxed));
    pthread_mutex_lock(&g_statl);
    PROM("mca_estimated_network_hashrate %.9e\n", g_net_rate);
    PROM("mca_network_difficulty %.9e\n", g_net_diff);
    pthread_mutex_unlock(&g_statl);
    PROM("mca_network_block_height %llu\n", (unsigned long long)g_net_height);
    pthread_mutex_lock(&g_werrl_lock);
    for (werr_t *e = g_werrl; e; e = e->next)
        PROM("mca_errors_total{wallet=\"%s\",type=\"%s\"} %llu\n",
             e->wallet, e->error, (unsigned long long)e->n);
    pthread_mutex_unlock(&g_werrl_lock);
    pthread_mutex_lock(&g_rejl);
    PROM("mca_node_block_rejects_total{reason=\"duplicate\"} %llu\n",
         (unsigned long long)g_rej_dup);
    PROM("mca_node_block_rejects_total{reason=\"inconclusive\"} %llu\n",
         (unsigned long long)g_rej_inconcl);
    for (int i = 0; i < 16; i++) {
        if (!g_rej_other[i].n) continue;
        char rs[64];
        snprintf(rs, sizeof rs, "%.47s", g_rej_other[i].reason);
        for (char *q = rs; *q; q++)
            if (*q == '"' || *q == '\\' || *q == '\n') *q = '_';
        PROM("mca_node_block_rejects_total{reason=\"%s\"} %llu\n",
             rs, (unsigned long long)g_rej_other[i].n);
    }
    pthread_mutex_unlock(&g_rejl);
    PROM("# HELP mca_dev_fee_percent Developer fee, percent of each block reward (0 = off).\n");
    PROM("# TYPE mca_dev_fee_percent gauge\n");
    PROM("mca_dev_fee_percent %.2f\n", cfg.dev_fee);
    PROM("\n");
    #undef PROM
}

// One-shot scrape: read the request (2 s timeout), answer with the current
// render, close. The event loop handles at most one scrape per pass.
static void prom_serve(int cfd)
{
    struct timeval tv = { 2, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char rq[2048];
    size_t rl = 0;
    rq[0] = 0;
    for (;;) {
        if (rl >= sizeof rq - 1) break;
        int k = recv(cfd, rq + rl, sizeof rq - 1 - rl, 0);
        if (k <= 0) break;
        rl += (size_t)k;
        rq[rl] = 0;
        if (memmem(rq, rl, "\r\n\r\n", 4) || memmem(rq, rl, "\n\n", 2)) break;
    }
    if (rl == 0) { close(cfd); return; }

    size_t cap = 8192 + (size_t)1200 * (size_t)cfg.max_workers;
    char *body = (char *)malloc(cap);
    if (!body) { close(cfd); return; }
    size_t blen;
    prom_render(body, cap, &blen);

    char hdr[256];
    int hl = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n", blen);
    (void)send(cfd, hdr, (size_t)hl, MSG_NOSIGNAL);
    (void)send(cfd, body, blen, MSG_NOSIGNAL);
    free(body);
    close(cfd);
}

// ---------------------------------------------------------------- housekeeping (10 s)

static time_t g_last_stats = 0;
static time_t g_last_status = 0;

static void tick(void)
{
    time_t now = time(NULL);

    // 15 s keepalive: re-notify the current job (same id, clean=false, no
    // set_difficulty) so a miner's no-progress timer never fires.
    pthread_mutex_lock(&g_joblock);
    if (g_cur &&
        now - (time_t)atomic_load_explicit(&g_last_notify, memory_order_relaxed) >= 15) {
        atomic_store_explicit(&g_last_notify, (unsigned long long)now, memory_order_relaxed);
        push_job(g_cur, 0, 0, NULL);
    }
    pthread_mutex_unlock(&g_joblock);

    // Idle / stall sweeps and dead-connection reaping.
    pthread_mutex_lock(&g_conl_lock);
    conn_t *c = g_conl;
    while (c) {
        conn_t *nx = c->next;
        if (c->dead) {
            if (c->fd >= 0) { close(c->fd); c->fd = -1; }
            if (c->wk) {
                pthread_mutex_lock(&g_wkl);
                c->wk->disconnects++;
                pthread_mutex_unlock(&g_wkl);
            }
            conn_unlink(c);
            c = nx;
            continue;
        }
        if (c->subscribed && c->authorized &&
            now - c->last_rx > (time_t)cfg.idle_timeout_s) {
            logf_("worker %s: idle timeout (%d s), closing",
                  c->worker[0] ? c->worker : "-", cfg.idle_timeout_s);
            c->dead = 1;
            if (c->fd >= 0) { close(c->fd); c->fd = -1; }
        } else if (c->partial_since && now - c->partial_since > (time_t)cfg.stall_timeout_s) {
            logf_("worker %s: stalled (no complete input for %d s), closing",
                  c->worker[0] ? c->worker : "-", cfg.stall_timeout_s);
            c->dead = 1;
            if (c->fd >= 0) { close(c->fd); c->fd = -1; }
        }
        c = nx;
    }
    pthread_mutex_unlock(&g_conl_lock);

    // Per-connection variable difficulty.
    pthread_mutex_lock(&g_conl_lock);
    for (c = g_conl; c; c = c->next)
        if (!c->dead)
            vardiff_eval(c);
    pthread_mutex_unlock(&g_conl_lock);

    if (now - g_last_stats >= 10) {
        g_last_stats = now;
        print_stats();
        if (cfg.log_stats) vardiff_stats();
    }
    if (now - g_last_status >= 60) {
        g_last_status = now;
        status_line();
    }
}

// ---------------------------------------------------------------- startup checks

static int check_address(const char *addr)
{
    char params[320];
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
            memcmp(nspk, g_spk, nl) == 0)
            ok = 1;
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

// ---------------------------------------------------------------- poller thread

// Long-polls getblocktemplate; publishes a new job on tip change (clean push
// with set_difficulty) or on a same-tip template refresh (at most once per
// 15 s). Errors back off 5/10/15 -> 30 s and drop the longpollid.
static void *poller_thread(void *arg)
{
    (void)arg;
    char *lp = NULL;
    uint8_t last_prev[32];
    int have_last = 0;
    time_t last_rate = 0;
    int backoff = 0;

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        char params[256];
        if (lp)
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"],\"longpollid\":\"%s\"}]", lp);
        else
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"]}]");

        jnode *root = NULL;
        char *err = NULL;
        if (rpc_call("getblocktemplate", params, &root, &err) < 0) {
            if (lp && err && strstr(err, "timeout")) { // a long poll that ran out with no new block: ask again at once
                free(err);
                continue;
            }
            logf_("getblocktemplate failed: %s", err);
            free(err);
            free(lp); lp = NULL; // stale longpollid: ask for a fresh one
            int d = backoff < 3 ? (backoff + 1) * 5 : 30;
            if (backoff < 3) backoff++;
            for (int i = 0; i < d && !atomic_load_explicit(&g_stop, memory_order_relaxed); i++)
                sleep(1);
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

        uint8_t prev[32] = {0};
        int have_prev = 0;
        jnode *ph = jn_get(tpl, "previousblockhash");
        if (ph && ph->t == JN_STR && ph->s && hex2bin(ph->s, prev, 32) == 0) {
            reverse32(prev);
            have_prev = 1;
        }
        char newlp[128] = {0};
        jnode *lpi = jn_get(tpl, "longpollid");
        if (lpi && lpi->t == JN_STR && lpi->s) {
            size_t n = strlen(lpi->s);
            if (n >= sizeof newlp) n = sizeof newlp - 1;
            memcpy(newlp, lpi->s, n);
            newlp[n] = 0;
        }

        int rotate = 0;
        int clean_reason = 0;
        time_t cur_made = 0;
        pthread_mutex_lock(&g_joblock);
        if (have_prev) {
            if (!g_cur) {
                rotate = 1;
                clean_reason = 1;
            } else if (!have_last || memcmp(prev, last_prev, 32) != 0) {
                rotate = 1;
                clean_reason = 1; // new tip
            } else if (lp && newlp[0] && strcmp(newlp, lp) != 0 &&
                       time(NULL) - g_cur->t_made >= 15) {
                rotate = 1;
                clean_reason = 2; // same tip, new template: at most once per 15 s
            }
            cur_made = g_cur ? g_cur->t_made : 0;
        }
        pthread_mutex_unlock(&g_joblock);

        if (rotate && have_prev) {
            job_t *j = (job_t *)calloc(1, sizeof *j);
            if (!j) {
                jn_free_root(root);
                free(root);
                sleep(1);
                continue;
            }
            if (tpl_to_job(tpl, j) == 0) {
                j->refcnt = 1; // ownership ref held by g_cur once published
                static uint64_t jobseq; // a new id for every template: a same-tip refresh must not reuse the id of the job it replaces
                j->seq = ++jobseq;
                uint8_t h[80];
                memcpy(h, j->prev, 32);
                put_le64(h + 32, j->seq);
                uint8_t digest[32];
                sha256d(h, 40, digest);
                bin2hex(digest, 8, j->id); // 16 hex chars + NUL
                j->t_made = time(NULL);
                char jid[17];
                memcpy(jid, j->id, 16);
                jid[16] = 0;
                int repush = clean_reason == 2;
                pthread_mutex_lock(&g_joblock);
                // Re-check under the lock (a same-tip refresh may have raced).
                if (!g_cur || memcmp(j->prev, g_cur->prev, 32) != 0)
                    publish_job(j);
                else if (repush && time(NULL) - cur_made >= 15)
                    publish_job(j);
                else
                    job_unref(j);
                pthread_mutex_unlock(&g_joblock);
                if (repush)
                    logf_("job %s re-pushed (same tip, new template)", jid);
            } else {
                job_unref(j);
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

        // Refresh the estimated network rate once a minute.
        if (time(NULL) - last_rate >= 60) {
            double rate = 0;
            if (fetch_network_rate(&rate) == 0) {
                pthread_mutex_lock(&g_statl);
                g_net_rate = rate;
                pthread_mutex_unlock(&g_statl);
            }
            last_rate = time(NULL);
        }

        jn_free_root(root);
        free(root);
        // Pace the poll: just rotated -> 1 s, no change -> 2 s.
        int nap = rotate ? 1 : 2;
        for (int i = 0; i < nap && !atomic_load_explicit(&g_stop, memory_order_relaxed); i++)
            sleep(1);
    }
    free(lp);
    return NULL;
}

// ---------------------------------------------------------------- event loop

static void event_loop(int lfd, int pfd)
{
    int cap = 16;
    struct pollfd *pf = (struct pollfd *)malloc((size_t)cap * sizeof *pf);
    conn_t **pfc = (conn_t **)malloc((size_t)cap * sizeof *pfc);
    if (!pf || !pfc) {
        logf_("event loop alloc failed");
        free(pf);
        free(pfc);
        return;
    }
    time_t last_tick = 0;

    for (;;) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) break;
        int npf = 0;
        pf[npf].fd = lfd; pf[npf].events = POLLIN; pfc[npf] = NULL; npf++;
        if (pfd >= 0) {
            if (npf >= cap) {
                cap *= 2;
                pf = (struct pollfd *)realloc(pf, (size_t)cap * sizeof *pf);
                pfc = (conn_t **)realloc(pfc, (size_t)cap * sizeof *pfc);
            }
            pf[npf].fd = pfd; pf[npf].events = POLLIN; pfc[npf] = NULL; npf++;
        }
        int c0 = npf;
        pthread_mutex_lock(&g_conl_lock);
        for (conn_t *c = g_conl; c; c = c->next) {
            if (c->dead || c->fd < 0) continue;
            if (npf >= cap) {
                cap *= 2;
                pf = (struct pollfd *)realloc(pf, (size_t)cap * sizeof *pf);
                pfc = (conn_t **)realloc(pfc, (size_t)cap * sizeof *pfc);
            }
            pf[npf].fd = c->fd;
            pf[npf].events = POLLIN;
            pfc[npf] = c;
            npf++;
        }
        pthread_mutex_unlock(&g_conl_lock);

        int r = poll(pf, (nfds_t)npf, 1000);
        time_t now = time(NULL);
        if (now - last_tick >= 10) {
            last_tick = now;
            tick();
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            logf_("poll: %s", strerror(errno));
            continue;
        }
        if (r == 0) continue;

        // Stratum listener: accept every pending connection.
        if (pf[0].revents & (POLLIN | POLLERR | POLLHUP)) {
            for (;;) {
                struct sockaddr_in ca;
                socklen_t cl = sizeof ca;
                int cfd = accept(lfd, (struct sockaddr *)&ca, &cl);
                if (cfd < 0) break; // EAGAIN: drained
                conn_accept(cfd, &ca);
            }
        }
        // Prometheus: at most one scrape per pass.
        if (pfd >= 0 && (pf[c0 - 1].revents & (POLLIN | POLLERR | POLLHUP))) {
            struct sockaddr_in pa;
            socklen_t pl = sizeof pa;
            int cfd = accept(pfd, (struct sockaddr *)&pa, &pl);
            if (cfd >= 0) prom_serve(cfd);
        }
        // Worker connections.
        for (int i = c0; i < npf; i++) {
            if (pfc[i] && (pf[i].revents & (POLLIN | POLLERR | POLLHUP))) {
                if (conn_read(pfc[i])) close_conn(pfc[i]);
            }
        }
    }
    free(pf);
    free(pfc);
}

// ---------------------------------------------------------------- config file

// key = value lines; '#' starts a comment. Unknown keys are logged and ignored.
// Apply one key/value pair (config file or environment).
static void cfg_set_kv(const char *key, const char *val, const char *path, int lineno)
{
    if (!strcmp(key, "listen"))                snprintf(cfg.listen, sizeof cfg.listen, "%s", val);
    else if (!strcmp(key, "stratum_port")) {
        char host[64] = "0.0.0.0";
        const char *c = strrchr(cfg.listen, ':');
        if (c) {
            size_t hl = (size_t)(c - cfg.listen);
            if (hl >= sizeof host) hl = sizeof host - 1;
            memcpy(host, cfg.listen, hl);
            host[hl] = 0;
        }
        snprintf(cfg.listen, sizeof cfg.listen, "%s:%d", host, atoi(val));
    }
    else if (!strcmp(key, "prom_port"))        cfg.prom_port = atoi(val);
    else if (!strcmp(key, "prom_host"))        snprintf(cfg.prom_host, sizeof cfg.prom_host, "%s", val);
    else if (!strcmp(key, "print_stats"))      cfg.print_stats = atoi(val);
    else if (!strcmp(key, "log_stats"))        cfg.log_stats = atoi(val);
    else if (!strcmp(key, "show_address"))     cfg.show_address = atoi(val);
    else if (!strcmp(key, "min_share_diff"))   cfg.min_share_diff = strtod(val, NULL);
    else if (!strcmp(key, "init_share_diff"))  cfg.init_share_diff = strtod(val, NULL);
    else if (!strcmp(key, "dev_fee"))          cfg.dev_fee = strtod(val, NULL);
    else if (!strcmp(key, "shares_per_min"))   cfg.shares_per_min = strtod(val, NULL);
    else if (!strcmp(key, "var_diff"))         cfg.var_diff = atoi(val);
    else if (!strcmp(key, "extranonce_size"))  cfg.en2sz = atoi(val);
    else if (!strcmp(key, "max_workers"))      cfg.max_workers = atoi(val);
    else if (!strcmp(key, "max_conns_per_ip")) cfg.max_conns_per_ip = atoi(val);
    else if (!strcmp(key, "idle_timeout_s"))   cfg.idle_timeout_s = atoi(val);
    else if (!strcmp(key, "stall_timeout_s"))  cfg.stall_timeout_s = atoi(val);
    else if (!strcmp(key, "verifier_threads")) cfg.verifier_threads = atoi(val);
    else if (!strcmp(key, "share_queue"))      cfg.share_queue = atoi(val);
    else if (!strcmp(key, "poll_timeout"))     cfg.poll_timeout = atoi(val);
    else if (!strcmp(key, "rpc_url"))          snprintf(cfg.rpc_url, sizeof cfg.rpc_url, "%s", val);
    else if (!strcmp(key, "rpc_cookie_file"))  snprintf(cfg.rpc_cookie, sizeof cfg.rpc_cookie, "%s", val);
    else if (!strcmp(key, "rpc_cookie"))       snprintf(cfg.rpc_cookie, sizeof cfg.rpc_cookie, "%s", val);
    else if (!strcmp(key, "rpc_user"))         snprintf(cfg.rpc_user, sizeof cfg.rpc_user, "%s", val);
    else if (!strcmp(key, "rpc_pass"))         snprintf(cfg.rpc_pass, sizeof cfg.rpc_pass, "%s", val);
    else if (!strcmp(key, "payout_address"))   snprintf(cfg.payout_address, sizeof cfg.payout_address, "%s", val);
    else if (!strcmp(key, "log_to_file"))      snprintf(g_logfile, sizeof g_logfile, "%s", val);
    else if (!strcmp(key, "log_dir"))          snprintf(g_logdir, sizeof g_logdir, "%s", val);
    else if (!strcmp(key, "block_dir"))        snprintf(g_blockdir, sizeof g_blockdir, "%s", val);
    else
        logf_("config %s:%d: unknown key %s (ignored)", path, lineno);
}

// Flat "key: value" (config.yaml style; "key = value" also accepted), '#' comments.
static int cfg_parse_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        logf_("cannot open config file %s: %s", path, strerror(errno));
        return -1;
    }
    char line[1024];
    int lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == 0 || *p == '\n') continue;
        char *eq = strchr(p, ':');
        if (!eq) eq = strchr(p, '=');
        if (!eq) {
            logf_("config %s:%d: expected key: value", path, lineno);
            continue;
        }
        *eq = 0;
        char *key = p;
        char *val = eq + 1;
        while (key[0] && key[strlen(key) - 1] == ' ') key[strlen(key) - 1] = 0;
        while (*val == ' ' || *val == '\t') val++;
        char *end = val + strlen(val);
        while (end > val && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ')) *--end = 0;
        // Inline comment.
        char *cm = strchr(val, '#');
        if (cm) {
            *cm = 0;
            while (*val && val[strlen(val) - 1] == ' ') val[strlen(val) - 1] = 0;
        }
        cfg_set_kv(key, val, path, lineno);
    }
    fclose(f);
    // Credentials in a world-readable config file: refuse to start.
    if (cfg.rpc_pass[0] || cfg.rpc_user[0] || cfg.rpc_cookie[0]) {
        struct stat st;
        if (stat(path, &st) == 0 && (st.st_mode & (S_IRGRP | S_IROTH))) {
            logf_("config file %s holds RPC credentials and is readable by group/others "
                  "(mode %03o); fix with chmod 0600", path, (unsigned)(st.st_mode & 0777));
            return -1;
        }
    }
    return 0;
}

// Environment overrides the config file (and static defaults).
// Environment overrides the config file (and static defaults).
// Every config key can come from MCA_<KEY> (upper-cased).
static void cfg_apply_env(void)
{
    static const char *keys[] = {
        "listen", "stratum_port", "prom_port", "prom_host", "print_stats",
        "log_stats", "show_address", "min_share_diff", "init_share_diff",
        "shares_per_min", "var_diff", "extranonce_size", "max_workers",
        "max_conns_per_ip", "idle_timeout_s", "stall_timeout_s",
        "verifier_threads", "share_queue", "poll_timeout", "rpc_url",
        "rpc_cookie_file", "rpc_cookie", "rpc_user", "rpc_pass",
        "payout_address", "log_to_file", "log_dir", "block_dir",
        "dev_fee",
    };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        char en[64];
        snprintf(en, sizeof en, "MCA_%s", keys[i]);
        for (size_t k = 4; en[k]; k++)
            if (en[k] >= 'a' && en[k] <= 'z') en[k] = (char)(en[k] - 32);
        const char *e = getenv(en);
        if (e && e[0]) cfg_set_kv(keys[i], e, "<env>", 0);
    }
}

// ---------------------------------------------------------------- main

static void usage(FILE *f)
{
    fprintf(f,
        "mercabridge %s - JSON-RPC -> stratum bridge for mercaminer (solo mining)\n"
        "  --config FILE          config file (default: none; env and CLI win)\n"
        "  --listen ADDR:PORT     stratum listen address (default 0.0.0.0:3333)\n"
        "  --address ADDR         payout address (Bech32 witness v2), validated at startup\n"
        "                         ($MCA_PAYOUT_ADDRESS; required)\n"
        "  --rpc-cookie FILE      node .cookie file, re-read on each call ($MCA_RPC_COOKIE)\n"
        "                         (with $MCA_RPC_URL; $MCA_RPC_USER + $MCA_RPC_PASS also work)\n"
        "  --prom-port N          prometheus scrape port, 0 disables (default 2114)\n"
        "  --log FILE             log file (default <log_dir>/mercabridge.log)\n"
        "  --extranonce-size N    extranonce2 size 1..8 (default 4)\n"
        "  --init-share-diff D    initial share difficulty (default: ~1 share / 3 s at rate)\n"
        "  --dev-fee P            developer fee, percent of each block reward (default 0.5,\n"
        "                         0 = off; $MCA_DEV_FEE)\n"
        "  --var-diff 0|1         per-worker variable difficulty (default 1)\n"
        "  --poll-timeout S       long-poll client timeout seconds (default 70)\n"
        "  --version              print version and exit\n",
        MB_VER);
}

static void on_signal(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
}

int main(int argc, char **argv)
{
    char cfgfile[512] = {0};
    char cli_listen[128] = {0};
    char cli_addr[256] = {0};
    char cli_cookie[512] = {0};
    char cli_log[512] = {0};
    int cli_prom = 0;
    int cli_en2sz = 0;
    int cli_vardiff = 0;
    int cli_poll = 0;
    double cli_initdiff = 0;
    double cli_devfee = -1;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--config"))          snprintf(cfgfile, sizeof cfgfile, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--listen"))     snprintf(cli_listen, sizeof cli_listen, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--address"))    snprintf(cli_addr, sizeof cli_addr, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--rpc-cookie")) snprintf(cli_cookie, sizeof cli_cookie, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--prom-port"))  cli_prom = i + 1 < argc ? atoi(argv[++i]) : 0;
        else if (!strcmp(a, "--log"))        snprintf(cli_log, sizeof cli_log, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--extranonce-size")) cli_en2sz = i + 1 < argc ? atoi(argv[++i]) : 0;
        else if (!strcmp(a, "--init-share-diff")) cli_initdiff = i + 1 < argc ? strtod(argv[++i], NULL) : 0;
        else if (!strcmp(a, "--dev-fee"))    cli_devfee = i + 1 < argc ? strtod(argv[++i], NULL) : 0;
        else if (!strcmp(a, "--var-diff"))   cli_vardiff = i + 1 < argc ? atoi(argv[++i]) : 0;
        else if (!strcmp(a, "--poll-timeout"))  cli_poll = i + 1 < argc ? atoi(argv[++i]) : 0;
        else if (!strcmp(a, "--version")) {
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

    // Precedence: static defaults < config file < environment < CLI.
    if (!cfgfile[0]) { // config.yaml beside the binary, if present.
        char exe[1024];
        ssize_t el = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (el > 0) {
            exe[el] = 0;
            char *sl = strrchr(exe, '/');
            if (sl) {
                snprintf(cfgfile, sizeof cfgfile, "%s/config.yaml", sl + 1);
                struct stat st;
                if (stat(cfgfile, &st) != 0) cfgfile[0] = 0;
            }
        }
    }
    if (cfgfile[0]) {
        if (cfg_parse_file(cfgfile) < 0) return 1;
    }
    cfg_apply_env();
    if (cli_listen[0])  snprintf(cfg.listen, sizeof cfg.listen, "%s", cli_listen);
    if (cli_addr[0]) {
        snprintf(cfg.payout_address, sizeof cfg.payout_address, "%s", cli_addr);
        fprintf(stderr, "warning: --address is visible in ps output; "
                        "prefer the config file or $MCA_PAYOUT_ADDRESS\n");
    }
    if (cli_cookie[0])  snprintf(cfg.rpc_cookie, sizeof cfg.rpc_cookie, "%s", cli_cookie);
    if (cli_prom)       cfg.prom_port = cli_prom;
    if (cli_en2sz)      cfg.en2sz = cli_en2sz;
    if (cli_vardiff)    cfg.var_diff = cli_vardiff;
    if (cli_poll)       cfg.poll_timeout = cli_poll;
    if (cli_initdiff)   cfg.init_share_diff = cli_initdiff;
    if (cli_devfee >= 0) cfg.dev_fee = cli_devfee;

    if (cfg.en2sz < 1 || cfg.en2sz > EN2_MAX) {
        fprintf(stderr, "extranonce size must be 1..%d\n", EN2_MAX);
        return 1;
    }

    // Directories + log file (default <log_dir>/mercabridge.log).
    char logpath[1024];
    if (cli_log[0])
        snprintf(logpath, sizeof logpath, "%s", cli_log);
    else if (g_logfile[0])
        snprintf(logpath, sizeof logpath, "%s", g_logfile);
    else
        snprintf(logpath, sizeof logpath, "%s/mercabridge.log", g_logdir);
    if (mkdir(g_logdir, 0755) < 0 && errno != EEXIST) {
        fprintf(stderr, "cannot create log dir %s: %s\n", g_logdir, strerror(errno));
        return 1;
    }
    if (g_blockdir[0]) {
        if (mkdir(g_blockdir, 0755) < 0 && errno != EEXIST) {
            fprintf(stderr, "cannot create block dir %s: %s\n", g_blockdir, strerror(errno));
            return 1;
        }
    } else {
        snprintf(g_blockdir, sizeof g_blockdir, "%s/blocks", g_logdir);
        if (mkdir(g_blockdir, 0755) < 0 && errno != EEXIST) {
            fprintf(stderr, "cannot create block dir %s: %s\n", g_blockdir, strerror(errno));
            return 1;
        }
    }
    g_logf = fopen(logpath, "a");
    if (!g_logf) {
        fprintf(stderr, "cannot open log file %s: %s\n", logpath, strerror(errno));
        return 1;
    }
    setvbuf(g_logf, NULL, _IOLBF, 0);

    if (!cfg.rpc_url[0] || !cfg.payout_address[0]) {
        logf_("need an RPC URL ($MCA_RPC_URL or rpc_url) and a payout address");
        usage(stderr);
        return 2;
    }
    if (!cfg.rpc_cookie[0] && !(cfg.rpc_user[0] && cfg.rpc_pass[0])) {
        logf_("need --rpc-cookie FILE / $MCA_RPC_COOKIE, or $MCA_RPC_USER + $MCA_RPC_PASS");
        return 2;
    }

    // Decode the payout address and build the scriptPubKey.
    char hrp[32];
    int witver = 0, progl = 0;
    uint8_t prog[40];
    if (bech32_decode(cfg.payout_address, hrp, sizeof hrp, &witver, prog, &progl)) {
        logf_("cannot decode payout address (bech32/bech32m)");
        return 2;
    }
    if (witness_spk(witver, prog, progl, g_spk, &g_spklen)) {
        logf_("unsupported witness program (version %d, %d bytes)", witver, progl);
        return 2;
    }
    if (cfg.show_address) {
        logf_("mercabridge %s: payout address %s (witness v%d, script %d bytes)",
              MB_VER, cfg.payout_address, witver, g_spklen);
    } else {
        // Masked by default: show the hrp, hide the rest.
        char amask[8];
        snprintf(amask, sizeof amask, "%.4s", cfg.payout_address);
        logf_("mercabridge %s: payout address %s*** (witness v%d, script %d bytes)",
              MB_VER, amask, witver, g_spklen);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (check_address(cfg.payout_address)) return 2;

    // Developer fee: on by default, off with dev_fee 0. A problem with the fee address never stops mining:
    // the fee is switched off and the whole reward goes to the payout address.
    {
        const char *da = getenv("MCA_TEST_DEV_ADDRESS"); // tests only (regtest addresses have another prefix)
        if (!da || !da[0]) da = DEV_FEE_ADDRESS;
        if (cfg.dev_fee < 0) cfg.dev_fee = 0;
        if (cfg.dev_fee > DEV_FEE_MAX) cfg.dev_fee = DEV_FEE_MAX;
        char dhrp[32];
        int dver = 0, dprogl = 0;
        uint8_t dprog[40];
        if (cfg.dev_fee <= 0) {
            logf_("dev fee: off (dev_fee 0)");
        } else if (!da[0] || strncmp(da, cfg.payout_address, strlen(hrp)) != 0 ||
                   bech32_decode(da, dhrp, sizeof dhrp, &dver, dprog, &dprogl) ||
                   witness_spk(dver, dprog, dprogl, g_devspk, &g_devspklen)) {
            g_devspklen = 0;
            cfg.dev_fee = 0;
            logf_("dev fee: off (no developer address for this network)");
        } else {
            g_dev_ppm = (uint32_t)(cfg.dev_fee * 10000.0 + 0.5);
            logf_("dev fee: %.2f%% of each block reward goes to the developer (set dev_fee: 0 to turn it off)", cfg.dev_fee);
        }
    }

    // Initial share difficulty: fixed value, or ~1 share per 60/shares_per_min s.
    if (cfg.init_share_diff <= 0) {
        double rate = 0;
        if (fetch_network_rate(&rate) == 0 && rate > 0.0 && cfg.shares_per_min > 0) {
            // hashes/share = 2^32 * d; shares/s = rate / (2^32 * d).
            cfg.init_share_diff = 60.0 * rate / (4294967296.0 * cfg.shares_per_min);
            logf_("network rate %.0f H/s -> init share diff %.3e (~%g shares/min)",
                  rate, cfg.init_share_diff, cfg.shares_per_min);
        } else {
            cfg.init_share_diff = cfg.min_share_diff;
            logf_("network rate unavailable; init share diff %.3e", cfg.init_share_diff);
        }
    }
    if (cfg.init_share_diff < cfg.min_share_diff) cfg.init_share_diff = cfg.min_share_diff;

    g_start = time(NULL);

    // Share queue + verifier pool.
    if (sq_init(cfg.share_queue) < 0) {
        logf_("share queue init failed");
        return 1;
    }
    for (int i = 0; i < cfg.verifier_threads; i++) {
        pthread_t vt;
        if (pthread_create(&vt, NULL, verifier_thread, NULL) == 0)
            pthread_detach(vt);
        else
            logf_("verifier %d spawn failed", i);
    }

    // Stratum listen socket.
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    const char *lcp = strrchr(cfg.listen, ':');
    char lhost[64] = "0.0.0.0";
    int lport = 3333;
    if (lcp) {
        size_t hl = (size_t)(lcp - cfg.listen);
        if (hl == 0 || hl >= sizeof lhost) hl = sizeof lhost - 1;
        memcpy(lhost, cfg.listen, hl);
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
    { long fl = fcntl(lfd, F_GETFL, 0); if (fl >= 0) fcntl(lfd, F_SETFL, fl | O_NONBLOCK); }
    if (bind(lfd, (struct sockaddr *)&la, sizeof la) < 0 || listen(lfd, 512) < 0) {
        logf_("bind %s:%d failed: %s", lhost, lport, strerror(errno));
        return 1;
    }
    logf_("stratum listening on %s:%d", lhost, lport);

    // Prometheus scrape socket.
    int pfd = -1;
    if (cfg.prom_port > 0) {
        struct sockaddr_in pa;
        memset(&pa, 0, sizeof pa);
        pa.sin_family = AF_INET;
        pa.sin_port = htons((uint16_t)cfg.prom_port);
        const char *ph = cfg.prom_host;
        if (!strcmp(ph, "0.0.0.0") || !strcmp(ph, "*") || !ph[0])
            pa.sin_addr.s_addr = htonl(INADDR_ANY);
        else if (inet_pton(AF_INET, ph, &pa.sin_addr) != 1) {
            logf_("bad prom host %s", ph);
            return 1;
        }
        pfd = socket(AF_INET, SOCK_STREAM, 0);
        if (pfd < 0) {
            logf_("prom socket failed: %s", strerror(errno));
            return 1;
        }
        setsockopt(pfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        { long fl = fcntl(pfd, F_GETFL, 0); if (fl >= 0) fcntl(pfd, F_SETFL, fl | O_NONBLOCK); }
        if (bind(pfd, (struct sockaddr *)&pa, sizeof pa) < 0 || listen(pfd, 4) < 0) {
            logf_("prom bind %s:%d failed: %s", ph, cfg.prom_port, strerror(errno));
            close(pfd);
            pfd = -1;
        } else {
            logf_("prometheus listening on %s:%d", ph, cfg.prom_port);
        }
    }

    pthread_t pt;
    pthread_create(&pt, NULL, poller_thread, NULL);
    pthread_detach(pt);

    event_loop(lfd, pfd);

    logf_("shutting down");
    // Close all worker connections.
    pthread_mutex_lock(&g_conl_lock);
    conn_t *c = g_conl;
    while (c) {
        conn_t *nx = c->next;
        if (c->fd >= 0) { close(c->fd); c->fd = -1; }
        conn_unlink(c);
        c = nx;
    }
    pthread_mutex_unlock(&g_conl_lock);
    close(lfd);
    if (pfd >= 0) close(pfd);
    return 0;
}
