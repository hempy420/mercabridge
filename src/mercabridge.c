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
// 0.4.0+: backup nodes (failover and back), colour-coded full-screen text interface
// with a settings screen (taken from the FKFC Hoosat bridge), solo difficulty.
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
#include <netdb.h>
#include <termios.h>
#include <sys/ioctl.h>

#include "mercahash2.h"
#include "sha256.h"
#include "u256.h"
#include "json_mini.h"

#define MB_VER "0.4.5a"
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
#define MAX_NODES 8       // main node + up to 7 backup nodes
#define DEFAULT_RPC_PORT 27776 // Mercatura mainnet RPC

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
    // 0.4.0 (from the FKFC Hoosat bridge)
    char backup_nodes[MAX_NODES - 1][256]; // used in this order when the main node is down or not synced
    int  nbackup;
    int  solo_mining;        // miners get the network difficulty, so they only report blocks
    int  rolling_stats;      // share counts in the table cover the last 24 h (0 = since the bridge started)
    int  var_diff_stats;     // log every difficulty change and the vardiff table
    int  remove_disconnected;// drop a rig's row as soon as it disconnects (0 = keep it for a day)
    int  tui;                // full-screen text interface when started in a terminal
    int  color;              // 0 off, 1 on, 2 auto (in a terminal, unless NO_COLOR is set)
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
    .var_diff_stats = 1,
    .tui            = 1,
    .color          = 2,
};

static FILE *g_logf = NULL;
static char g_logdir[512] = ".";
static char g_blockdir[600];
static char g_logfile[1024]; // log_to_file / --log target (optional)
static atomic_int g_stop = 0;
static atomic_int g_tui_on = 0; // the text interface owns the terminal: log lines go to the log screen only

// ---------------------------------------------------------------- logging

// The last LOGRING log lines, for the text interface's log pane and log screen.
#define LOGRING 1000
static char *g_logring[LOGRING];
static int g_loghead = 0, g_logn = 0;
static pthread_mutex_t g_logl = PTHREAD_MUTEX_INITIALIZER;

static void logring_add(const char *hms, const char *msg)
{
    size_t n = strlen(hms) + strlen(msg) + 2;
    char *s = (char *)malloc(n);
    if (!s) return;
    snprintf(s, n, "%s %s", hms, msg);
    for (char *p = s; *p; p++)
        if ((unsigned char)*p < 32 || (unsigned char)*p > 126) *p = ' '; // the screen is plain ASCII
    pthread_mutex_lock(&g_logl);
    free(g_logring[g_loghead]);
    g_logring[g_loghead] = s;
    g_loghead = (g_loghead + 1) % LOGRING;
    if (g_logn < LOGRING) g_logn++;
    pthread_mutex_unlock(&g_logl);
}

// Copies up to max log lines, newest last, skipping the newest `skip` lines. Returns the count; free each line.
static int logring_tail(char **out, int max, int skip)
{
    pthread_mutex_lock(&g_logl);
    if (skip > g_logn) skip = g_logn;
    int avail = g_logn - skip;
    int n = avail < max ? avail : max;
    for (int i = 0; i < n; i++) {
        int idx = (g_loghead - skip - n + i + 2 * LOGRING) % LOGRING;
        out[i] = strdup(g_logring[idx] ? g_logring[idx] : "");
    }
    pthread_mutex_unlock(&g_logl);
    return n;
}

static void logf_(const char *fmt, ...)
{
    char t[32], hms[16];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(t, sizeof t, "%Y-%m-%d %H:%M:%S", &tm);
    strftime(hms, sizeof hms, "%H:%M:%S", &tm);
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (!atomic_load_explicit(&g_tui_on, memory_order_relaxed))
        fprintf(stderr, "%s %s\n", t, msg);
    if (g_logf) {
        fprintf(g_logf, "%s %s\n", t, msg);
        fflush(g_logf);
    }
    logring_add(hms, msg);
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

// One table per job (about 1.3 MB), created with the job and freed with it. Until 0.4.5 no job ever got one, so
// seen_add() took every share as new and a share sent again was accepted again.
static seen_t *seen_new(void)
{
    seen_t *s = (seen_t *)calloc(1, sizeof *s);
    if (!s) return NULL; // fail open: shares are accepted without the duplicate check
    pthread_mutex_init(&s->lock, NULL);
    return s;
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
static double g_init_diff = 1e-6;   // share difficulty a new connection starts with (init_share_diff, or worked out)
static atomic_int g_solo = 0;       // cfg.solo_mining, readable from every thread
// Share difficulty for solo mode: a hair under the network difficulty, so that every hash that is a block
// also passes as a share (rounding in the share target must never turn a block into a "low difficulty" share).
#define SOLO_DIFF_MARGIN 0.9999
static double nbits_to_diff(uint32_t nbits);
// The share target is worked out from round(difficulty * 1e9) (u256_share_target, as miners do), so the solo
// difficulty is rounded down to whole 1e-9 steps: the margin then always holds. Below 1e-9 (only regtest has such
// an easy network) the smallest step is used, and a few blocks can miss the share target there.
static double solo_diff_for(uint32_t nbits)
{
    double steps = floor(nbits_to_diff(nbits) * SOLO_DIFF_MARGIN * 1e9);
    return (steps < 1 ? 1 : steps) / 1e9;
}

static void job_ref(job_t *j) { atomic_fetch_add_explicit(&j->refcnt, 1, memory_order_relaxed); }

static void job_free_tx(job_t *j)
{
    for (int i = 0; i < j->ntx; i++) free(j->tx[i].data);
    j->ntx = 0;
}

static void job_unref(job_t *j)
{
    if (!j) return;
    if (atomic_fetch_sub_explicit(&j->refcnt, 1, memory_order_acq_rel) != 1) return; // the last holder frees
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

// One minute of a worker's 24 h history.
typedef struct { uint32_t t; uint32_t acc, stale, inv; double work; } wmin_t;

typedef struct worker_s {
    char label[128];
    char wallet[256];
    uint64_t acc, stale, invalid, dup, blocks, accepted, disconnects, jobs_sent;
    double diff_acc;
    struct { uint32_t t; double work; } win[60];
    wmin_t w24[1440];  // per minute, last 24 h
    uint32_t ip;
    double diff;
    double tuned_diff; // the share difficulty auto-tune last settled on for this rig: where it starts again after a reconnect
    double exp_blk;    // blocks this worker's accepted shares were expected to find (sum of share diff / network diff)
    time_t t_start, last_active, last_block;
    char agent[32];    // miner software, from mining.subscribe
    int conns;         // live connections (worked out when the table is drawn)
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
    // Under the lock: the screen and metrics threads walk this list while the event loop adds to it.
    pthread_mutex_lock(&g_wkl);
    worker_t *w = g_wk;
    while (w && strcmp(w->label, user)) w = w->next;
    if (!w && g_wkcount < cfg.max_workers && (w = (worker_t *)calloc(1, sizeof *w)) != NULL) {
        worker_split(user, w->label, sizeof w->label, w->wallet, sizeof w->wallet);
        w->t_start = w->last_active = time(NULL);
        w->next = g_wk;
        g_wk = w;
        g_wkcount++;
    }
    pthread_mutex_unlock(&g_wkl);
    return w;
}

// The worker's slot for the current minute in the 24 h ring (cleared when it is reused). Caller holds g_wkl.
static wmin_t *worker_minute(worker_t *w, time_t now)
{
    uint32_t m = (uint32_t)(now / 60);
    uint32_t wi = m % 1440;
    if (w->w24[wi].t != m) {
        w->w24[wi].t = m;
        w->w24[wi].work = 0;
        w->w24[wi].acc = w->w24[wi].stale = w->w24[wi].inv = 0;
    }
    return &w->w24[wi];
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
    wmin_t *mn = worker_minute(w, now);
    mn->work += work;
    mn->acc++;
    pthread_mutex_unlock(&g_wkl);
}

static void worker_inc(worker_t *w, const char *field)
{
    if (!w) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_wkl);
    wmin_t *mn = worker_minute(w, now);
    if (!strcmp(field, "acc")) { w->acc++; mn->acc++; }
    else if (!strcmp(field, "stale")) { w->stale++; mn->stale++; }
    else if (!strcmp(field, "invalid")) { w->invalid++; mn->inv++; }
    else if (!strcmp(field, "dup")) { w->dup++; mn->stale++; }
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
    atomic_int dead;
    uint32_t ip;
    time_t t_start, last_rx, partial_since;
    atomic_llong last_any; // last traffic either way; written from the event loop and from threads that send
    uint8_t *rbuf;
    size_t rlen;
    uint8_t en1[EN1_SZ];
    char en1hex[EN1_SZ * 2 + 1];
    char worker[256];
    char wallet[256];
    char agent[32];      // miner software, from mining.subscribe
    int swap_branch;     // send merkle_branch 4-byte group-swapped (legacy mercaminer); set once at subscribe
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
    if (atomic_fetch_sub_explicit(&c->refcnt, 1, memory_order_acq_rel) != 1) return; // the last holder frees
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
    c->t_start = c->last_rx = now;
    atomic_store_explicit(&c->last_any, (long long)now, memory_order_relaxed);
    c->rbuf = (uint8_t *)malloc(RBUF_CAP);
    c->diff = g_init_diff > 0 ? g_init_diff : cfg.min_share_diff;
    c->diff = c->diff < cfg.min_share_diff ? cfg.min_share_diff : c->diff;
    c->prev_diff = c->diff;
    c->vd_t0 = now;
    pthread_mutex_init(&c->wlock, NULL);
    pthread_mutex_lock(&g_conl_lock); // other threads walk the list
    c->next = g_conl;
    g_conl = c;
    g_conncount++;
    pthread_mutex_unlock(&g_conl_lock);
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

// Closes the socket. Under the write lock: a verifier thread may be about to send a reply on it, and a closed
// descriptor number can be handed straight to the next rig that connects.
static void conn_close_fd(conn_t *c)
{
    pthread_mutex_lock(&c->wlock);
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    pthread_mutex_unlock(&c->wlock);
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
    atomic_store_explicit(&c->last_any, (long long)time(NULL), memory_order_relaxed);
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
        double diff_before = c->diff;
        if (send_diff && atomic_load_explicit(&g_solo, memory_order_relaxed) && !c->fixed) {
            // Solo: the miner gets the network difficulty of this job, so it only reports blocks.
            double sd = solo_diff_for(j->nbits);
            if (sd > 0 && sd != c->diff) {
                c->prev_diff = c->diff;
                c->diff = sd;
            }
        }
        if (send_diff)
            off = snprintf(buf + off, sizeof buf - (size_t)off,
                           "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}\n", c->diff);
        off += snprintf(buf + off, sizeof buf - (size_t)off,
                        "{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"%s\",\"%s\",\"%s\",\"%s\",[",
                        j->id, prevhex, cb1h, cb2h);
        for (int b = 0; b < j->branch_depth; b++) {
            char bh[65];
            // Stratum v1 merkle_branch hashes are raw internal 32-byte txids (not word-swapped like prevhash).
            // mercaminer (all versions up to 0.8.x, incl. FKFC builds that report as mercaminer) reads them
            // group-swapped, the form bridges before 0.4.3 sent, so it keeps getting that form.
            if (c->swap_branch) storage_to_hex(j->branch[b], bh);
            else bin2hex(j->branch[b], 32, bh);
            off += snprintf(buf + off, sizeof buf - (size_t)off, "%s\"%s\"", b ? "," : "", bh);
        }
        snprintf(buf + off, sizeof buf - (size_t)off,
                 "],\"%08x\",\"%08x\",\"%08x\",%s]}\n",
                 j->version, j->nbits, j->curtime, clean ? "true" : "false");

        pthread_mutex_lock(&c->wlock);
        conn_send_nolock(c, buf);
        pthread_mutex_unlock(&c->wlock);
        c->jobs_sent++;
        if (send_diff && (only != NULL || c->diff != diff_before)) {
            // Difficulty was initialized or changed for this connection: restart the vardiff tracker.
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

// Where one node is and how to log in to it.
typedef struct {
    char host[128];
    int  port;
    char path[128];
    char auth[760];   // "Authorization: Basic ...\r\n" from a login in the node's URL; "" = the main login
    char show[160];   // host:port, for screens and logs (never the login)
} nodeaddr_t;

// ---------------------------------------------------------------- nodes (main + backups), state

#define NODE_PROBE_S 5         // seconds between health checks of each node
#define NODE_FAIL_CHECKS 2     // failed checks in a row before the bridge leaves the node it is using
#define NODE_RETURN_CHECKS 3   // good checks in a row before the bridge goes back to a node higher in the list
#define NODE_CALL_TIMEOUT 10   // seconds for a health check call

// One node in the list. The bridge mines on the first healthy node of the list, moves down the list when that
// one fails, and back up once a node higher in the list has been healthy for a few checks - like the backup
// pools of a miner.
typedef struct {
    int used;
    int bad_url;               // the URL could not be read: never used
    char url[256];             // as configured (may hold a login: never shown)
    nodeaddr_t a;
    unsigned ver;              // new for every URL put in a slot: results of an older check are dropped
    int checked;               // at least one health check finished
    int connected;             // answers RPC calls
    int synced;                // can hand out work: not in initial block download, has peers, not behind
    int fails, good;           // failed / good checks in a row
    int peers;                 // -1 = unknown
    long long blocks, headers;
    double latency_ms;
    char chain[16];
    char err[120];             // why the node is down or not synced ("" = fine)
} node_t;

static node_t g_nodes[MAX_NODES];
static int g_nnodes = 0;
static int g_active = -1;               // index into g_nodes of the node in use, -1 = none
static unsigned g_node_ver = 0;
static unsigned long long g_node_switches = 0;
static atomic_uint g_node_gen = 1;      // changes whenever the node in use changes
static pthread_mutex_t g_nodel = PTHREAD_MUTEX_INITIALIZER;

// ---------------------------------------------------------------- RPC client, calls

static void b64_encode(const char *in, char *out, size_t cap)
{
    static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0, n = strlen(in);
    const uint8_t *p = (const uint8_t *)in;
    for (size_t i = 0; i < n && o + 5 < cap; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16;
        if (i + 1 < n) v |= (uint32_t)p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = 0;
}

// The main login: the node's cookie file (re-read on every call: the node writes a new one when it restarts),
// or rpc_user/rpc_pass. Thread-safe (no static buffers: the poller, the verifiers and the node checks all call it).
static void auth_header(char *out, size_t cap)
{
    char up[1024] = {0};
    if (cfg.rpc_cookie[0]) {
        FILE *f = fopen(cfg.rpc_cookie, "r");
        if (f) {
            if (!fgets(up, sizeof up, f)) up[0] = 0;
            fclose(f);
            up[strcspn(up, "\r\n")] = 0;
        }
    }
    if (!up[0]) snprintf(up, sizeof up, "%s:%s", cfg.rpc_user, cfg.rpc_pass);
    char b64[1400];
    b64_encode(up, b64, sizeof b64);
    snprintf(out, cap, "Authorization: Basic %s\r\n", b64);
    memset(up, 0, sizeof up);
}

// Reads http://[user:pass@]host[:port][/path] (or host[:port]). The port defaults to Mercatura's mainnet RPC
// port. Returns 0, or -1 with the reason in err.
static int node_parse_url(const char *url, nodeaddr_t *a, char *err, size_t errcap)
{
    memset(a, 0, sizeof *a);
    const char *u = url;
    while (*u == ' ' || *u == '\t') u++;
    if (!strncmp(u, "https://", 8)) { snprintf(err, errcap, "https is not supported, use http://"); return -1; }
    if (!strncmp(u, "http://", 7)) u += 7;
    const char *end = u + strcspn(u, "/ \t");
    const char *at = NULL;
    for (const char *p = u; p < end; p++)
        if (*p == '@') at = p;
    if (at) {
        char up[512];
        size_t ul = (size_t)(at - u);
        if (ul >= sizeof up) { snprintf(err, errcap, "login too long"); return -1; }
        memcpy(up, u, ul);
        up[ul] = 0;
        if (!strchr(up, ':')) { snprintf(err, errcap, "a login in a node URL is user:password@"); return -1; }
        char b64[700];
        b64_encode(up, b64, sizeof b64);
        snprintf(a->auth, sizeof a->auth, "Authorization: Basic %s\r\n", b64);
        memset(up, 0, sizeof up);
        u = at + 1;
    }
    const char *colon = NULL;
    for (const char *p = u; p < end; p++)
        if (*p == ':') colon = p;
    const char *hend = colon ? colon : end;
    size_t hl = (size_t)(hend - u);
    if (hl == 0 || hl >= sizeof a->host) { snprintf(err, errcap, "no host in node URL"); return -1; }
    memcpy(a->host, u, hl);
    a->host[hl] = 0;
    for (const char *p = a->host; *p; p++)
        if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '-' || *p == '_')) {
            snprintf(err, errcap, "bad host in node URL");
            return -1;
        }
    a->port = DEFAULT_RPC_PORT;
    if (colon) {
        char *pe;
        long pt = strtol(colon + 1, &pe, 10);
        if (pe != end || pt < 1 || pt > 65535) { snprintf(err, errcap, "bad port in node URL"); return -1; }
        a->port = (int)pt;
    }
    if (*end == '/') {
        size_t pl = strcspn(end, " \t\r\n");
        if (pl >= sizeof a->path) pl = sizeof a->path - 1;
        memcpy(a->path, end, pl);
        a->path[pl] = 0;
    } else {
        snprintf(a->path, sizeof a->path, "/");
    }
    snprintf(a->show, sizeof a->show, "%s:%d", a->host, a->port);
    return 0;
}

// TCP connect with a time limit (a node that is switched off must not hold the caller for minutes).
static int tcp_connect(const nodeaddr_t *a, int timeout_s, char *err, size_t errcap)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)a->port);
    if (inet_pton(AF_INET, a->host, &sa.sin_addr) != 1) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(a->host, NULL, &hints, &res) != 0 || !res) {
            snprintf(err, errcap, "cannot find host %s", a->host);
            if (res) freeaddrinfo(res);
            return -1;
        }
        sa.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
        freeaddrinfo(res);
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { snprintf(err, errcap, "%s", strerror(errno)); return -1; }
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int r = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (r < 0 && errno != EINPROGRESS) {
        snprintf(err, errcap, "%s", strerror(errno));
        close(fd);
        return -1;
    }
    if (r < 0) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int pr;
        do { pr = poll(&pfd, 1, timeout_s * 1000); } while (pr < 0 && errno == EINTR);
        int soerr = 0;
        socklen_t sl = sizeof soerr;
        if (pr <= 0) {
            snprintf(err, errcap, "no answer within %d s", timeout_s);
            close(fd);
            return -1;
        }
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        if (soerr) {
            snprintf(err, errcap, "%s", strerror(soerr));
            close(fd);
            return -1;
        }
    }
    fcntl(fd, F_SETFL, fl);
    return fd;
}

// One HTTP POST. gen != 0: give up when the node in use changes (a long poll on a node the bridge has left).
// Returns 0 with the body in *out, or -1 with the reason in *err.
static int http_post_to(const nodeaddr_t *a, const char *body, char **out, char **err, int *http_code,
                        int timeout_s, unsigned gen)
{
    char e[160];
    int fd = tcp_connect(a, timeout_s < 5 ? timeout_s : 5, e, sizeof e);
    if (fd < 0) {
        char m[200];
        snprintf(m, sizeof m, "RPC connect failed: %s", e);
        *err = strdup(m);
        return -1;
    }
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    char auth[1500];
    if (a->auth[0]) snprintf(auth, sizeof auth, "%s", a->auth);
    else auth_header(auth, sizeof auth);
    const char *reqfmt = "POST %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "User-Agent: mercabridge/%s\r\n"
                         "Content-Type: application/json\r\n"
                         "%s"
                         "Connection: close\r\n"
                         "Content-Length: %zu\r\n"
                         "\r\n"
                         "%s";
    int rn = snprintf(NULL, 0, reqfmt, a->path, a->host, a->port, MB_VER, auth, strlen(body), body);
    if (rn < 0) { close(fd); *err = strdup("RPC format error"); return -1; }
    char *reqbuf = (char *)malloc((size_t)rn + 1);
    if (!reqbuf) { close(fd); *err = strdup("out of memory"); return -1; }
    snprintf(reqbuf, (size_t)rn + 1, reqfmt, a->path, a->host, a->port, MB_VER, auth, strlen(body), body);
    memset(auth, 0, sizeof auth);
    size_t off = 0;
    while (off < (size_t)rn) {
        int k = send(fd, reqbuf + off, (size_t)rn - off, MSG_NOSIGNAL);
        if (k <= 0) { free(reqbuf); close(fd); *err = strdup("RPC send failed"); return -1; }
        off += (size_t)k;
    }
    free(reqbuf);

    size_t cap = 8192, len = 0;
    char *rb = (char *)malloc(cap);
    if (!rb) { close(fd); *err = strdup("out of memory"); return -1; }
    time_t deadline = time(NULL) + timeout_s;
    int code = 0;
    for (;;) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            free(rb); close(fd); *err = strdup("stopping"); return -1;
        }
        if (gen && atomic_load_explicit(&g_node_gen, memory_order_relaxed) != gen) {
            free(rb); close(fd); *err = strdup("node switched"); return -1;
        }
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval stv = {1, 0};
        int r = select(fd + 1, &rf, NULL, NULL, &stv);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(rb); close(fd); *err = strdup("RPC select failed"); return -1;
        }
        if (r == 0) {
            if (time(NULL) > deadline) { free(rb); close(fd); *err = strdup("RPC timeout"); return -1; }
            continue;
        }
        if (len + 65537 > cap) {
            while (cap < len + 65537) {
                cap *= 2;
                if (cap > 64u * 1024 * 1024) { free(rb); close(fd); *err = strdup("RPC response too large"); return -1; }
            }
            char *nrb = (char *)realloc(rb, cap);
            if (!nrb) { free(rb); close(fd); *err = strdup("out of memory"); return -1; }
            rb = nrb;
        }
        int k = recv(fd, rb + len, 65536, 0);
        if (k <= 0) break;
        len += (size_t)k;
    }
    close(fd);
    if (len < 5) { free(rb); *err = strdup("RPC empty response"); return -1; }
    rb[len] = 0;
    if (sscanf(rb, "HTTP/1.%*d %d", &code) != 1) { free(rb); *err = strdup("RPC bad status line"); return -1; }
    *http_code = code;
    char *he = strstr(rb, "\r\n\r\n");
    if (!he) { free(rb); *err = strdup("RPC bad headers"); return -1; }
    char *bodyp = he + 4;
    int chunked = 0;
    char *cl = strcasestr(rb, "Content-Length:");
    char *te = strcasestr(rb, "Transfer-Encoding:");
    if (cl && cl > he) cl = NULL;
    if (te && te > he) te = NULL;
    if (te && strstr(te, "chunked")) chunked = 1;
    if (!chunked) {
        size_t bl = cl ? (size_t)strtoul(cl + 15, NULL, 10) : len - (size_t)(bodyp - rb);
        if ((size_t)(bodyp - rb) + bl > len) { free(rb); *err = strdup("RPC short body"); return -1; }
        *out = (char *)malloc(bl + 1);
        if (!*out) { free(rb); *err = strdup("out of memory"); return -1; }
        memcpy(*out, bodyp, bl);
        (*out)[bl] = 0;
        free(rb);
        return 0;
    }
    char *o = (char *)malloc(len + 1);
    if (!o) { free(rb); *err = strdup("out of memory"); return -1; }
    size_t ol = 0;
    char *p = bodyp;
    for (;;) {
        char *eol = strstr(p, "\r\n");
        if (!eol) break;
        *eol = 0;
        size_t sz = strtoul(p, NULL, 16);
        p = eol + 2;
        if (sz == 0) break;
        if (ol + sz > len || p + sz > rb + len) break;
        memcpy(o + ol, p, sz);
        ol += sz;
        p += sz + 2;
        if (p > rb + len) break;
    }
    o[ol] = 0;
    *out = o;
    free(rb);
    return 0;
}

// One JSON-RPC call to one node. Returns 0 (result in *out_root), -1 when the node did not answer, or -2 when it
// answered with an error (reason in *errmsg either way). timeout_s 0 = poll_timeout.
static int rpc_call_to(const nodeaddr_t *a, unsigned gen, int timeout_s, const char *method, const char *params,
                       jnode **out_root, char **errmsg)
{
    if (!a || !a->host[0]) { *errmsg = strdup("no node"); return -1; }
    if (timeout_s <= 0) timeout_s = cfg.poll_timeout;
    size_t blen = strlen(method) + strlen(params) + 64;
    char *body = (char *)malloc(blen);
    if (!body) { *errmsg = strdup("out of memory"); return -1; }
    snprintf(body, blen, "{\"id\":1,\"method\":\"%s\",\"params\":%s}", method, params);
    char *resp = NULL, *err = NULL;
    int http_code = 0;
    int rc = http_post_to(a, body, &resp, &err, &http_code, timeout_s, gen);
    if (rc < 0) { free(body); *errmsg = err; return -1; }
    if (http_code == 401 || http_code == 403) {
        free(resp);
        resp = NULL;
        if (!a->auth[0] && cfg.rpc_cookie[0]) { // the node may have written a new cookie: read it and try once more
            sleep(1);
            rc = http_post_to(a, body, &resp, &err, &http_code, timeout_s, gen);
            if (rc < 0) { free(body); *errmsg = err; return -1; }
            if (http_code == 401 || http_code == 403) {
                free(resp); free(body); *errmsg = strdup("RPC auth failed (cookie rotated twice?)"); return -2;
            }
        } else {
            free(body); *errmsg = strdup("RPC auth failed (wrong login for this node)"); return -2;
        }
    }
    free(body);
    jnode *root = (jnode *)calloc(1, sizeof *root);
    if (!root) { *errmsg = strdup("out of memory"); free(resp); return -1; }
    if (jn_parse(resp, root)) {
        char e[64];
        snprintf(e, sizeof e, http_code != 200 ? "RPC http %d" : "RPC bad JSON", http_code);
        *errmsg = strdup(e);
        free(root); free(resp);
        return -2;
    }
    // Errors come back with HTTP 500 (or 404 for an unknown method) and an error object: keep its message.
    jnode *e = jn_get(root, "error");
    if (e && e->t != JN_NULL) {
        char buf[512];
        jnode *em = jn_get(e, "message");
        snprintf(buf, sizeof buf, "RPC error: %s", em && em->t == JN_STR ? em->s : "?");
        *errmsg = strdup(buf);
        jn_free_root(root);
        free(root); free(resp);
        return -2;
    }
    if (http_code != 200) {
        char eb[64];
        snprintf(eb, sizeof eb, "RPC http %d", http_code);
        *errmsg = strdup(eb);
        jn_free_root(root);
        free(root); free(resp);
        return -2;
    }
    *out_root = root;
    free(resp);
    return 0;
}

// Copies the node in use. Returns its index, or -1 when no node is in use.
static int node_active(nodeaddr_t *a, unsigned *gen)
{
    pthread_mutex_lock(&g_nodel);
    int i = g_active;
    if (i >= 0 && a) *a = g_nodes[i].a;
    if (gen) *gen = atomic_load_explicit(&g_node_gen, memory_order_relaxed);
    pthread_mutex_unlock(&g_nodel);
    return i;
}

// One call to the node in use (same return values as rpc_call_to).
static int rpc_call(const char *method, const char *params, jnode **out_root, char **errmsg)
{
    nodeaddr_t a;
    if (node_active(&a, NULL) < 0) { *errmsg = strdup("no node is answering"); return -1; }
    return rpc_call_to(&a, 0, 0, method, params, out_root, errmsg);
}

// ---------------------------------------------------------------- nodes (main + backups), checks and switching

static const char *node_role(int i, char *buf, size_t n)
{
    if (i == 0) snprintf(buf, n, "main");
    else snprintf(buf, n, "backup %d", (unsigned char)i);
    return buf;
}

// Picks the node to mine on (caller holds g_nodel): stay on the node in use until it has failed
// NODE_FAIL_CHECKS checks in a row, then take the first healthy node of the list; go back to a node higher in
// the list once it has passed NODE_RETURN_CHECKS checks in a row. Returns 1 when the node in use changed.
static int node_evaluate_locked(void)
{
    int cur = g_active;
    int leave = cur < 0 || g_nodes[cur].fails >= NODE_FAIL_CHECKS;
    int pick = -1, before = cur >= 0;
    int unchecked = 0; // at start: a node higher in the list has not been checked yet, so do not pick a lower one
    for (int i = 0; i < g_nnodes; i++) {
        if (i == cur) { before = 0; continue; }
        node_t *n = &g_nodes[i];
        if (cur < 0 && !n->checked && !n->bad_url) { unchecked = 1; break; }
        if (!n->connected || !n->synced) continue;
        if (leave || (before && n->good >= NODE_RETURN_CHECKS)) { pick = i; break; }
    }
    if (pick < 0 && cur < 0 && !unchecked) // nothing synced: at least talk to a node that answers
        for (int i = 0; i < g_nnodes; i++)
            if (g_nodes[i].connected) { pick = i; break; }
    if (pick < 0 || pick == cur) return 0;
    char r1[16], r2[16];
    if (cur < 0) {
        logf_("using node %s (%s)", g_nodes[pick].a.show, node_role(pick, r1, sizeof r1));
    } else if (!leave) {
        logf_("going back to node %s (%s): synced again for %d checks; leaving %s (%s)", g_nodes[pick].a.show,
              node_role(pick, r2, sizeof r2), NODE_RETURN_CHECKS, g_nodes[cur].a.show, node_role(cur, r1, sizeof r1));
    } else {
        logf_("switching node: %s (%s, %s) -> %s (%s)", g_nodes[cur].a.show, node_role(cur, r1, sizeof r1),
              g_nodes[cur].err[0] ? g_nodes[cur].err : "not answering", g_nodes[pick].a.show,
              node_role(pick, r2, sizeof r2));
    }
    g_active = pick;
    if (cur >= 0) g_node_switches++;
    atomic_fetch_add_explicit(&g_node_gen, 1, memory_order_relaxed);
    return 1;
}

// Stores the result of one health check of node i (dropped if the slot has been given another URL meanwhile).
static void node_record(int i, unsigned ver, int connected, int synced, double ms, long long blocks,
                        long long headers, int peers, const char *chain, const char *why)
{
    pthread_mutex_lock(&g_nodel);
    if (i >= g_nnodes || g_nodes[i].ver != ver) { pthread_mutex_unlock(&g_nodel); return; }
    node_t *n = &g_nodes[i];
    char role[16];
    node_role(i, role, sizeof role);
    if (n->checked && n->connected && !connected)
        logf_("node %s (%s) is not answering: %s", n->a.show, role, why && why[0] ? why : "?");
    else if (n->checked && !n->connected && connected)
        logf_("node %s (%s) is answering again", n->a.show, role);
    if (connected && n->checked && n->connected && n->synced && !synced)
        logf_("node %s (%s) is not ready to mine on: %s", n->a.show, role, why && why[0] ? why : "?");
    else if (connected && synced && n->checked && (!n->synced || !n->connected))
        logf_("node %s (%s) is synced", n->a.show, role);
    n->checked = 1;
    n->connected = connected;
    n->synced = connected && synced;
    n->latency_ms = ms;
    if (connected) {
        n->blocks = blocks;
        n->headers = headers;
        n->peers = peers;
        if (chain && chain[0]) snprintf(n->chain, sizeof n->chain, "%s", chain);
    }
    snprintf(n->err, sizeof n->err, "%s", why ? why : "");
    if (n->synced) {
        n->good++;
        n->fails = 0;
    } else {
        n->good = 0;
        n->fails++;
    }
    node_evaluate_locked();
    pthread_mutex_unlock(&g_nodel);
}

static long long jn_ll(jnode *o, const char *k, long long dflt)
{
    jnode *v = o ? jn_get(o, k) : NULL;
    return v && v->t == JN_NUM && v->s ? strtoll(v->s, NULL, 10) : dflt;
}

// One health check: getblockchaininfo (initial block download, blocks vs headers, chain) and getconnectioncount
// (a mainnet node with no peers refuses getblocktemplate).
static void node_check(int i, unsigned ver, const nodeaddr_t *a)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    jnode *root = NULL;
    char *err = NULL;
    int rc = rpc_call_to(a, 0, NODE_CALL_TIMEOUT, "getblockchaininfo", "[]", &root, &err);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    if (rc < 0) {
        char why[120];
        const char *e = err ? err : "?";
        if (!strncmp(e, "RPC connect failed: ", 20)) e += 20;
        if (!strncmp(e, "RPC error: ", 11)) e += 11;
        snprintf(why, sizeof why, "%s", e);
        node_record(i, ver, rc == -2, 0, ms, -1, -1, -1, "", why);
        free(err);
        return;
    }
    jnode *res = jn_get(root, "result");
    long long blocks = jn_ll(res, "blocks", -1), headers = jn_ll(res, "headers", -1);
    jnode *ibdn = res ? jn_get(res, "initialblockdownload") : NULL;
    int ibd = ibdn && ibdn->t == JN_BOOL && ibdn->b;
    char chain[16] = "";
    jnode *ch = res ? jn_get(res, "chain") : NULL;
    if (ch && ch->t == JN_STR && ch->s) snprintf(chain, sizeof chain, "%s", ch->s);
    jn_free_root(root);
    free(root);
    root = NULL;

    int peers = -1;
    rc = rpc_call_to(a, 0, NODE_CALL_TIMEOUT, "getconnectioncount", "[]", &root, &err);
    if (rc == 0) {
        jnode *r = jn_get(root, "result");
        if (r && r->t == JN_NUM && r->s) peers = atoi(r->s);
        jn_free_root(root);
        free(root);
    } else {
        free(err); // an older node without the call: peers stay unknown
        if (rc == -1) { node_record(i, ver, 0, 0, ms, -1, -1, -1, "", "stopped answering"); return; }
    }

    char why[120] = "";
    int synced = 1;
    if (ibd) {
        synced = 0;
        snprintf(why, sizeof why, "initial block download (block %lld of %lld)", blocks, headers);
    } else if (peers == 0 && !strcmp(chain, "main")) {
        synced = 0;
        snprintf(why, sizeof why, "no peers");
    } else if (blocks >= 0 && headers >= 0 && headers - blocks > 2) {
        synced = 0;
        snprintf(why, sizeof why, "behind (block %lld of %lld)", blocks, headers);
    }
    node_record(i, ver, 1, synced, ms, blocks, headers, peers, chain, why);
}

// One thread per slot of the node list; an empty slot just waits.
static void *node_probe_thread(void *arg)
{
    int i = (int)(intptr_t)arg;
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        nodeaddr_t a;
        unsigned ver = 0;
        int use = 0;
        pthread_mutex_lock(&g_nodel);
        if (i < g_nnodes && g_nodes[i].used && !g_nodes[i].bad_url) {
            a = g_nodes[i].a;
            ver = g_nodes[i].ver;
            use = 1;
        }
        pthread_mutex_unlock(&g_nodel);
        if (use) node_check(i, ver, &a);
        for (int t = 0; t < NODE_PROBE_S * 10 && !atomic_load_explicit(&g_stop, memory_order_relaxed); t++) {
            usleep(100000);
            pthread_mutex_lock(&g_nodel);
            int changed = !(i < g_nnodes && g_nodes[i].used && g_nodes[i].ver == ver);
            pthread_mutex_unlock(&g_nodel);
            if (changed && (use || i < g_nnodes)) break; // a new URL in this slot: check it now
        }
    }
    return NULL;
}

// Sets the node list: the main node first, then the backups in order. What is known about a node that stays in
// the list is kept, and so is the node in use if it stays.
static void nodes_set(const char *main_url, char backups[][256], int nb)
{
    const char *urls[MAX_NODES];
    int n = 0;
    if (main_url && main_url[0]) urls[n++] = main_url;
    for (int i = 0; i < nb && n < MAX_NODES; i++) {
        if (!backups[i][0]) continue;
        int dup = 0;
        for (int k = 0; k < n; k++)
            if (!strcmp(urls[k], backups[i])) dup = 1;
        if (!dup) urls[n++] = backups[i];
    }
    pthread_mutex_lock(&g_nodel);
    node_t old[MAX_NODES];
    int oldn = g_nnodes;
    memcpy(old, g_nodes, sizeof old);
    char cur_url[256] = "";
    if (g_active >= 0) snprintf(cur_url, sizeof cur_url, "%s", g_nodes[g_active].url);
    memset(g_nodes, 0, sizeof g_nodes);
    g_nnodes = 0;
    int was_active = g_active >= 0;
    g_active = -1;
    for (int k = 0; k < n; k++) {
        node_t *nd = &g_nodes[g_nnodes];
        int found = 0;
        for (int o = 0; o < oldn; o++)
            if (old[o].used && !strcmp(old[o].url, urls[k])) { *nd = old[o]; found = 1; break; }
        if (!found) {
            nd->used = 1;
            snprintf(nd->url, sizeof nd->url, "%s", urls[k]);
            nd->ver = ++g_node_ver;
            nd->peers = -1;
            nd->blocks = nd->headers = -1;
            char e[120];
            if (node_parse_url(urls[k], &nd->a, e, sizeof e) < 0) {
                nd->bad_url = 1;
                snprintf(nd->err, sizeof nd->err, "%s", e);
                snprintf(nd->a.show, sizeof nd->a.show, "(node %d)", g_nnodes + 1);
                logf_("node %d: %s", g_nnodes + 1, e);
            }
        }
        if (cur_url[0] && !strcmp(nd->url, cur_url)) g_active = g_nnodes;
        g_nnodes++;
    }
    if (was_active && g_active < 0) atomic_fetch_add_explicit(&g_node_gen, 1, memory_order_relaxed);
    node_evaluate_locked();
    pthread_mutex_unlock(&g_nodel);
}

// The other nodes that answer (for offering a found block when the node in use does not answer), in list order.
static int nodes_others(int skip, nodeaddr_t *out)
{
    int n = 0;
    pthread_mutex_lock(&g_nodel);
    for (int i = 0; i < g_nnodes; i++)
        if (i != skip && g_nodes[i].connected && !g_nodes[i].bad_url) out[n++] = g_nodes[i].a;
    pthread_mutex_unlock(&g_nodel);
    return n;
}

// Snapshot of the node list for screens and metrics.
static int nodes_copy(node_t *out, int *active)
{
    pthread_mutex_lock(&g_nodel);
    int n = g_nnodes;
    memcpy(out, g_nodes, sizeof(node_t) * (size_t)n);
    if (active) *active = g_active;
    pthread_mutex_unlock(&g_nodel);
    for (int i = 0; i < n; i++) {
        memset(out[i].url, 0, sizeof out[i].url);   // logins stay out of every copy
        memset(out[i].a.auth, 0, sizeof out[i].a.auth);
    }
    return n;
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
    nodeaddr_t na;
    int ai = node_active(&na, NULL);
    int rc = ai >= 0 ? rpc_call_to(&na, 0, 0, "submitblock", params, &root, &err) : -1;
    if (ai < 0 && !err) err = strdup("no node is answering");
    if (rc == -1) {
        // The node in use did not answer: offer the block to every other node that answers, in list order.
        nodeaddr_t others[MAX_NODES];
        int no = nodes_others(ai, others);
        for (int k = 0; k < no && rc == -1; k++) {
            logf_("submitblock: node in use did not answer (%s), sending the block to %s", err ? err : "?",
                  others[k].show);
            free(err);
            err = NULL;
            rc = rpc_call_to(&others[k], 0, 0, "submitblock", params, &root, &err);
        }
    }
    if (rc < 0) {
        logf_("submitblock RPC failed: %s", err ? err : "?");
        // a node that answered with an error says why; a node that did not answer is "rpc error"
        add_rej_other(rc == -2 && err ? (strncmp(err, "RPC error: ", 11) ? err : err + 11) : "rpc error");
        free(err);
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
        c->wk->blocks++; // submitted (mca_blocks_mined)
        if (accepted) {  // the screens count a block only when the node took it
            c->wk->accepted++;
            c->wk->last_block = time(NULL);
        }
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
    if (!cfg.var_diff || atomic_load_explicit(&g_solo, memory_order_relaxed)) return;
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
        // 2b. Far too few shares: once 7 were due, fewer than 15% of them have come (none at all, as a rule, when
        // the starting difficulty is far too high for the rig). Do not wait for the window to end: a rig on a
        // difficulty ten times too high would otherwise take minutes to tune, and a slow one would hit the idle
        // timeout first and start again from the top.
        double due = duration * cfg.shares_per_min;
        if (!changed && c->diff > cfg.min_share_diff && due >= 7.0 && (double)shares <= due * 0.15) {
            ndiff = c->diff * (ratio > 0.1 ? ratio : 0.1);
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
    if (c->wk) {
        pthread_mutex_lock(&g_wkl);
        c->wk->tuned_diff = c->diff;
        pthread_mutex_unlock(&g_wkl);
    }

    char line[256];
    snprintf(line, sizeof line,
             "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}\n", c->diff);
    pthread_mutex_lock(&c->wlock);
    conn_send_nolock(c, line);
    pthread_mutex_unlock(&c->wlock);
    if (cfg.var_diff_stats)
        logf_("vardiff: worker %s diff %.9e (rate %.2f/min, ratio %.2f)",
              c->worker[0] ? c->worker : "-", c->diff, share_rate, ratio);
}

// ---------------------------------------------------------------- handlers

// Dotted form of an IPv4 address held in network byte order (sin_addr.s_addr), first octet first.
static void ip_to_str(uint32_t ip_net, char *out, size_t n)
{
    const uint8_t *b = (const uint8_t *)&ip_net;
    snprintf(out, n, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

// Which miners get merkle_branch in the old group-swapped form (see push_job). Standard Stratum v1
// miners (hoo_gpu, hoo_cpu, cpuminer-opt, ...) need the raw form, or every job whose block holds a
// transaction gives "low difficulty" shares. Permanent: see the "mca" tag note in handle_subscribe.
static int branch_swapped_for_agent(const char *agent)
{
    return agent && !strncasecmp(agent, "mercaminer/", 11);
}

static void handle_subscribe(conn_t *c, const char *rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *ag = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    if (ag && ag->t == JN_STR && ag->s) {
        size_t i = 0;
        for (; ag->s[i] && i < sizeof c->agent - 1; i++) {
            char ch = ag->s[i];
            c->agent[i] = (ch >= 32 && ch < 127 && ch != '"' && ch != '\\') ? ch : '_';
        }
        c->agent[i] = 0;
    }
    c->swap_branch = branch_swapped_for_agent(c->agent);
    uint8_t r[EN1_SZ];
    if (getrandom(r, EN1_SZ, 0) != (ssize_t)EN1_SZ)
        for (int i = 0; i < EN1_SZ; i++) r[i] = (uint8_t)(rand() & 0xff);
    memcpy(c->en1, r, EN1_SZ);
    bin2hex(c->en1, EN1_SZ, c->en1hex);
    c->subscribed = 1;
    atomic_store_explicit(&c->last_any, (long long)time(NULL), memory_order_relaxed);
    c->vd_t0 = time(NULL);
    c->vd_widx = 0;
    atomic_store_explicit(&c->vd_shares, 0, memory_order_relaxed);
    // Nested result: [ [subscriptions], "<en1hex>", <en2sz> ]. The miner reads res[1]
    // as the extranonce1 hex string and res[2] as the extranonce2 size (bytes).
    // WIRE CONTRACT: the "mca" subscription tag is how mercaminer (0.8.4a on) recognises a
    // mercabridge and reads merkle_branch group-swapped; from anything else it reads raw.
    // The tag and the mercaminer/ exception (branch_swapped_for_agent) must change together:
    // drop the exception only in a release that also changes this tag.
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
    worker_t *wk = worker_get(c->worker);
    // The screen and metrics threads read these fields of every connection in the list: change them under its lock.
    pthread_mutex_lock(&g_conl_lock);
    if (pwdiff > 0) {
        c->prev_diff = c->diff;
        c->diff = pwdiff < cfg.min_share_diff ? cfg.min_share_diff : pwdiff;
        c->fixed = 1;
    }
    c->wk = wk;
    if (c->wk) {
        pthread_mutex_lock(&g_wkl);
        c->wk->ip = c->ip;
        // A rig that was here before starts on the difficulty auto-tune had found for it, not from the top again.
        if (!c->fixed && cfg.var_diff && c->wk->tuned_diff > 0) {
            c->prev_diff = c->diff;
            c->diff = c->wk->tuned_diff < cfg.min_share_diff ? cfg.min_share_diff : c->wk->tuned_diff;
        }
        c->wk->diff = c->diff;
        if (c->agent[0]) snprintf(c->wk->agent, sizeof c->wk->agent, "%s", c->agent);
        pthread_mutex_unlock(&g_wkl);
    }
    c->authorized = 1;
    pthread_mutex_unlock(&g_conl_lock);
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
        if (!strcmp(m->s, "mining.subscribe")) handle_subscribe(c, rid, &root);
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
    atomic_store_explicit(&c->last_any, (long long)time(NULL), memory_order_relaxed);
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
    // Probe a silent rig after 60 s, then every 15 s; 4 unanswered probes (2 minutes in all) close the connection.
    int kidle = 60, kintvl = 15, kcnt = 4;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &kidle, sizeof kidle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kintvl, sizeof kintvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &kcnt, sizeof kcnt);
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
    conn_close_fd(c);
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
static void publish_job(job_t *j, int clean)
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
    push_job(j, clean, clean, NULL);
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


// Short duration for table cells: 5s, 1m05s, 2h03m, 2d03h.
static void short_dur(time_t secs, char *out, size_t cap)
{
    if (secs < 0) secs = 0;
    if (secs >= 172800) snprintf(out, cap, "%dd%02dh", (int)(secs / 86400), (int)((secs % 86400) / 3600));
    else if (secs >= 3600) snprintf(out, cap, "%dh%02dm", (int)(secs / 3600), (int)((secs % 3600) / 60));
    else if (secs >= 60) snprintf(out, cap, "%dm%02ds", (int)(secs / 60), (int)(secs % 60));
    else snprintf(out, cap, "%ds", (int)secs);
}

// ---------------------------------------------------------------- stats snapshot

// One row of the rig table.
typedef struct {
    char name[48];
    char miner[32];
    double diff;
    double r10, r1, r24;          // H/s over 10 min, 1 h, 24 h
    uint64_t acc, stale, inv, blocks;
    time_t since_share;           // seconds since the last share
    time_t online;                // seconds since the rig first connected (-1 = not shown)
    int conns;
    int quiet, bad, offline, fee;
} srow_t;

// Everything the screens show, taken in one go.
typedef struct {
    srow_t *rows;                 // rigs sorted by name, then the "Miner dev fee" row when there is one
    int nrows;
    srow_t all;
    int nrig;                     // rigs with a share in the last 10 minutes
    double net_rate, net_diff, ours;
    unsigned long long height;
    double exp_blk;
    uint64_t found;               // blocks the node accepted
    time_t last_blk;
    char last_who[48];
    uint64_t rd, ri, ro;          // blocks the node refused: duplicate, inconclusive, other
    char oth[512];
    const char *unit;
    double div;
    node_t nodes[MAX_NODES];
    int nnodes, active;
    time_t now;
} snap_t;

static int srow_cmp(const void *a, const void *b)
{
    const srow_t *x = (const srow_t *)a, *y = (const srow_t *)b;
    return strcmp(x->name, y->name);
}

static void snap_collect(snap_t *s)
{
    memset(s, 0, sizeof *s);
    time_t now = time(NULL);
    s->now = now;
    uint32_t nowmin = (uint32_t)(now / 60);

    // live connections per worker and their difficulty now
    pthread_mutex_lock(&g_conl_lock);
    pthread_mutex_lock(&g_wkl);
    for (worker_t *w = g_wk; w; w = w->next) w->conns = 0;
    for (conn_t *c = g_conl; c; c = c->next)
        if (!c->dead && c->authorized && c->wk) {
            c->wk->conns++;
            c->wk->diff = c->diff;
        }
    pthread_mutex_unlock(&g_wkl);
    pthread_mutex_unlock(&g_conl_lock);

    pthread_mutex_lock(&g_statl);
    s->net_rate = g_net_rate;
    s->net_diff = g_net_diff;
    pthread_mutex_unlock(&g_statl);
    s->height = atomic_load_explicit(&g_net_height, memory_order_relaxed);

    pthread_mutex_lock(&g_wkl);
    int nw = 0;
    for (worker_t *w = g_wk; w; w = w->next) nw++;
    s->rows = (srow_t *)calloc((size_t)nw + 1, sizeof(srow_t));
    srow_t fee;
    memset(&fee, 0, sizeof fee);
    snprintf(fee.name, sizeof fee.name, "Miner dev fee");
    fee.online = -1;
    fee.fee = 1;
    int nfee = 0;
    time_t fee_last = 0;
    for (worker_t *w = g_wk; w && s->rows; w = w->next) {
        char nm[32];
        worker_show(w->label, nm, sizeof nm);
        s->exp_blk += w->exp_blk;
        s->found += w->accepted;
        if (w->last_block > s->last_blk) {
            s->last_blk = w->last_block;
            snprintf(s->last_who, sizeof s->last_who, "%s", nm);
        }
        if (now - w->last_active > 86400) continue;                      // gone for a day: off the table
        if (cfg.remove_disconnected && w->conns == 0) continue;          // or as soon as it disconnects
        double age = (double)(now - w->t_start);
        if (age < 60) age = 60;
        double t10 = 0, t1 = 0, t24 = 0;
        uint64_t ra = 0, rs = 0, ri = 0;
        for (int i = 0; i < 1440; i++) {
            const wmin_t *m = &w->w24[i];
            if (!m->t) continue;
            uint32_t ago = nowmin - m->t;
            if (ago < 10) t10 += m->work;
            if (ago < 60) t1 += m->work;
            if (ago < 1440) { t24 += m->work; ra += m->acc; rs += m->stale; ri += m->inv; }
        }
        srow_t r;
        memset(&r, 0, sizeof r);
        r.r10 = t10 / (age < 600 ? age : 600.0);
        r.r1 = t1 / (age < 3600 ? age : 3600.0);
        r.r24 = t24 / (age < 86400 ? age : 86400.0);
        if (cfg.rolling_stats) { r.acc = ra; r.stale = rs; r.inv = ri; }
        else { r.acc = w->acc; r.stale = w->stale + w->dup; r.inv = w->invalid; }
        r.blocks = w->accepted;
        r.conns = w->conns;
        if (!strncmp(nm, "devfee-", 7)) { // miners' own dev fee logins: one row
            nfee++;
            fee.r10 += r.r10; fee.r1 += r.r1; fee.r24 += r.r24;
            fee.acc += r.acc; fee.stale += r.stale; fee.inv += r.inv; fee.blocks += r.blocks;
            fee.conns += r.conns;
            if (w->last_active > fee_last) fee_last = w->last_active;
            continue;
        }
        if (w->conns > 1) snprintf(r.name, sizeof r.name, "%s (x%d)", nm, w->conns);
        else snprintf(r.name, sizeof r.name, "%s", nm);
        snprintf(r.miner, sizeof r.miner, "%s", w->agent[0] ? w->agent : "-");
        char *mu = strstr(r.miner, "-MULTI"); // "SRBMiner-MULTI/3.8.4" -> "SRBMiner/3.8.4": fits the column
        if (mu) memmove(mu, mu + 6, strlen(mu + 6) + 1);
        r.diff = w->diff;
        r.since_share = now - w->last_active;
        r.online = now - w->t_start;
        r.offline = w->conns == 0;
        // On solo difficulty a rig only reports blocks: no shares for hours is normal there, not a warning,
        // and a rig counts as online while it is connected.
        int solo = atomic_load_explicit(&g_solo, memory_order_relaxed);
        r.quiet = !solo && r.since_share > 120;
        r.bad = r.inv * 100 > r.acc + r.inv;
        if (solo ? !r.offline : r.since_share <= 600) s->nrig++;
        s->rows[s->nrows++] = r;
    }
    pthread_mutex_unlock(&g_wkl);
    if (s->rows) qsort(s->rows, (size_t)s->nrows, sizeof(srow_t), srow_cmp);
    if (nfee && s->rows) {
        fee.since_share = now - fee_last;
        fee.bad = fee.inv * 100 > fee.acc + fee.inv;
        snprintf(fee.miner, sizeof fee.miner, "-");
        s->rows[s->nrows++] = fee;
    }
    srow_t *a = &s->all;
    snprintf(a->name, sizeof a->name, "All");
    a->online = -1;
    a->since_share = -1;
    for (int i = 0; i < s->nrows; i++) {
        srow_t *r = &s->rows[i];
        a->r10 += r->r10; a->r1 += r->r1; a->r24 += r->r24;
        a->acc += r->acc; a->stale += r->stale; a->inv += r->inv; a->blocks += r->blocks;
        a->conns += r->conns;
    }
    s->ours = a->r1;
    double top = a->r10 > a->r1 ? a->r10 : a->r1;
    s->unit = top >= 1e9 ? "GH/s" : top >= 1e6 ? "MH/s" : top >= 1e3 ? "kH/s" : "H/s";
    s->div = top >= 1e9 ? 1e9 : top >= 1e6 ? 1e6 : top >= 1e3 ? 1e3 : 1.0;

    pthread_mutex_lock(&g_rejl);
    s->rd = g_rej_dup;
    s->ri = g_rej_inconcl;
    for (int i = 0; i < 16; i++) {
        if (!g_rej_other[i].n) continue;
        s->ro += g_rej_other[i].n;
        size_t ol = strlen(s->oth);
        snprintf(s->oth + ol, sizeof s->oth - ol, ", %.47s %llu", g_rej_other[i].reason,
                 (unsigned long long)g_rej_other[i].n);
    }
    pthread_mutex_unlock(&g_rejl);
    s->nnodes = nodes_copy(s->nodes, &s->active);
}

static void snap_free(snap_t *s)
{
    free(s->rows);
    s->rows = NULL;
}

// ---------------------------------------------------------------- styled text (screens and the stats table)

// Colour coding, as in the FKFC Hoosat bridge: green = fine, yellow = worth a look, red = needs attention,
// dim = not in use, cyan = headings and explanations.
enum { S_NONE, S_BOLD, S_DIM, S_RED, S_BRED, S_GREEN, S_BGREEN, S_YELLOW, S_BYELLOW, S_CYAN, S_BCYAN, S_REV, S_N };
static const char *const SGR[S_N] = { "", "1", "2", "31", "1;31", "32", "1;32", "33", "1;33", "36", "1;36", "7" };

// One line of plain ASCII text with a style per character.
#define SL_MAX 512
typedef struct {
    int n;
    char c[SL_MAX];
    unsigned char st[SL_MAX];
} sline_t;

static void sl_add(sline_t *l, int st, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void sl_add(sline_t *l, int st, const char *fmt, ...)
{
    char tmp[SL_MAX + 1];
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (k < 0) return;
    for (int i = 0; tmp[i] && l->n < SL_MAX; i++) {
        unsigned char ch = (unsigned char)tmp[i];
        l->c[l->n] = (ch >= 32 && ch < 127) ? (char)ch : ' ';
        l->st[l->n] = (unsigned char)st;
        l->n++;
    }
}

// A dim rule across width columns (120 when width <= 0).
static void sl_rule(sline_t *l, int width)
{
    int w = width > 0 ? width : 120;
    if (w > SL_MAX) w = SL_MAX;
    for (int i = 0; i < w && l->n < SL_MAX; i++) {
        l->c[l->n] = '-';
        l->st[l->n] = S_DIM;
        l->n++;
    }
}

// A table cell: cut (ending in ~) or padded to w columns.
static void sl_cell(sline_t *l, int st, const char *s, int w, int right)
{
    int len = (int)strlen(s);
    if (len > w) sl_add(l, st, "%.*s~", w > 1 ? w - 1 : 0, s);
    else if (right) sl_add(l, st, "%*s", w, s);
    else sl_add(l, st, "%-*s", w, s);
}

// Writes the line: cut or padded to width (width <= 0: as it is, without trailing spaces), with colour codes when
// color is set. out is always terminated.
static size_t sl_emit(const sline_t *l, int width, int color, char *out, size_t cap)
{
    size_t o = 0;
    int n = l->n;
    if (width <= 0)
        while (n > 0 && l->c[n - 1] == ' ') n--;
    else if (n > width)
        n = width;
    int cur = S_NONE;
    for (int i = 0; i < n && o + 20 < cap; i++) {
        int st = l->st[i];
        if (color && st != cur) {
            if (cur != S_NONE) o += (size_t)snprintf(out + o, cap - o, "\x1b[0m");
            if (st != S_NONE) o += (size_t)snprintf(out + o, cap - o, "\x1b[%sm", SGR[st]);
            cur = st;
        }
        out[o++] = l->c[i];
    }
    if (color && cur != S_NONE && o + 5 < cap) o += (size_t)snprintf(out + o, cap - o, "\x1b[0m");
    for (int i = n; width > 0 && i < width && o + 1 < cap; i++) out[o++] = ' ';
    out[o] = 0;
    return o;
}

typedef struct {
    sline_t *v;
    int n, cap;
} lines_t;

static sline_t *ln_new(lines_t *L)
{
    if (L->n >= L->cap) {
        int nc = L->cap ? L->cap * 2 : 64;
        sline_t *nv = (sline_t *)realloc(L->v, sizeof(sline_t) * (size_t)nc);
        if (!nv) { static sline_t junk; junk.n = 0; return &junk; }
        L->v = nv;
        L->cap = nc;
    }
    sline_t *l = &L->v[L->n++];
    l->n = 0;
    return l;
}

static void ln_free(lines_t *L)
{
    free(L->v);
    L->v = NULL;
    L->n = L->cap = 0;
}

// ---------------------------------------------------------------- the rig table and the summary

enum { C_RIG, C_MINER, C_DIFF, C_R10, C_R1, C_R24, C_ACC, C_STALE, C_STALEP, C_INV, C_BLK, C_LAST, C_ONLINE, C_N };
typedef struct {
    const char *title;
    int width;
    int right;
    int keep; // on a narrow screen the columns with the lowest value are left out first
} col_t;
static const col_t COLS[C_N] = {
    {"Rig", 16, 0, 100},      {"Miner", 16, 0, 10},    {"Diff", 9, 1, 35},
    {"10m", 9, 1, 90},        {"1h", 8, 1, 85},        {"24h", 8, 1, 40},
    {"Accepted", 9, 1, 70},   {"Stale", 6, 1, 55},     {"Stale%", 6, 1, 20},
    {"Invalid", 7, 1, 65},    {"Blocks", 6, 1, 75},    {"Last share", 10, 1, 50},
    {"Online", 9, 1, 30},
};

// The columns that fit in width (width <= 0: all of them). Returns how many, in on[].
static int table_cols(int width, int *on)
{
    int keep[C_N], n = C_N;
    for (int i = 0; i < C_N; i++) keep[i] = 1;
    for (;;) {
        int total = 1 + 18 - 1; // margin, room for the longest note ("  ! invalid shares"), no space before column 1
        for (int i = 0; i < C_N; i++)
            if (keep[i]) total += COLS[i].width + 1;
        if (width <= 0 || total <= width || n <= 3) break;
        int drop = -1;
        for (int i = 0; i < C_N; i++)
            if (keep[i] && (drop < 0 || COLS[i].keep < COLS[drop].keep)) drop = i;
        keep[drop] = 0;
        n--;
    }
    int k = 0;
    for (int i = 0; i < C_N; i++)
        if (keep[i]) on[k++] = i;
    return k;
}

static void table_header(sline_t *l, const int *on, int ncol, const char *unit)
{
    for (int k = 0; k < ncol; k++) {
        int c = on[k];
        char t[32];
        if (c == C_R10) snprintf(t, sizeof t, "%s 10m", unit);
        else snprintf(t, sizeof t, "%s", COLS[c].title);
        sl_add(l, S_BCYAN, k ? " " : "");
        sl_cell(l, S_BCYAN, t, COLS[c].width, COLS[c].right);
    }
}

static void table_row(sline_t *l, const int *on, int ncol, const srow_t *r, double div, int st)
{
    for (int k = 0; k < ncol; k++) {
        int c = on[k];
        char v[64] = "";
        switch (c) {
        case C_RIG: snprintf(v, sizeof v, "%s", r->name); break;
        case C_MINER: snprintf(v, sizeof v, "%s", r->miner); break;
        case C_DIFF: if (r->diff > 0) snprintf(v, sizeof v, "%.4g", r->diff); break;
        // On solo difficulty there are no shares to measure with: "-" is honest, "0.00" would look like a stopped rig.
        case C_R10: if (cfg.solo_mining && r->r10 <= 0) snprintf(v, sizeof v, "-"); else snprintf(v, sizeof v, "%.2f", r->r10 / div); break;
        case C_R1: if (cfg.solo_mining && r->r1 <= 0) snprintf(v, sizeof v, "-"); else snprintf(v, sizeof v, "%.2f", r->r1 / div); break;
        case C_R24: if (cfg.solo_mining && r->r24 <= 0) snprintf(v, sizeof v, "-"); else snprintf(v, sizeof v, "%.2f", r->r24 / div); break;
        case C_ACC: snprintf(v, sizeof v, "%llu", (unsigned long long)r->acc); break;
        case C_STALE: snprintf(v, sizeof v, "%llu", (unsigned long long)r->stale); break;
        case C_STALEP: {
            uint64_t t = r->acc + r->stale + r->inv;
            snprintf(v, sizeof v, "%.1f%%", t ? 100.0 * (double)r->stale / (double)t : 0.0);
            break;
        }
        case C_INV: snprintf(v, sizeof v, "%llu", (unsigned long long)r->inv); break;
        case C_BLK: snprintf(v, sizeof v, "%llu", (unsigned long long)r->blocks); break;
        case C_LAST: if (r->since_share >= 0) short_dur(r->since_share, v, sizeof v); break;
        case C_ONLINE: if (r->online >= 0) short_dur(r->online, v, sizeof v); break;
        }
        sl_add(l, st, k ? " " : "");
        sl_cell(l, st, v, COLS[c].width, COLS[c].right);
    }
    if (r->offline && !r->fee) sl_add(l, st, "  offline");
    else if (r->bad) sl_add(l, st, "  ! invalid shares");
    else if (r->quiet && !r->fee) sl_add(l, st, "  ! no shares");
}

static int row_style(const srow_t *r)
{
    if (r->offline && !r->fee) return S_DIM;
    if (r->bad) return S_RED;
    if (r->quiet && !r->fee) return S_YELLOW;
    return S_NONE;
}

// The node line: which node is in use and how it is doing; how many other nodes are ready.
static void node_line(sline_t *l, const snap_t *s)
{
    sl_add(l, S_BOLD, "Node      ");
    if (s->active < 0) {
        sl_add(l, S_BRED, "no node is answering - mining is paused");
    } else {
        const node_t *n = &s->nodes[s->active];
        char role[16];
        node_role(s->active, role, sizeof role);
        int st = S_GREEN;
        const char *state = "synced";
        if (!n->connected) { st = S_BRED; state = "not answering"; }
        else if (!n->synced) { st = S_YELLOW; state = "not synced"; }
        else if (s->active > 0) st = S_YELLOW; // on a backup: fine, but the main node needs a look
        sl_add(l, st, "%s %s, %s", n->a.show, role, state);
        if (n->connected && !n->synced && n->err[0]) sl_add(l, st, " (%s)", n->err);
        if (!n->connected && n->err[0]) sl_add(l, st, " (%s)", n->err);
        if (n->connected) {
            if (n->peers >= 0) sl_add(l, S_DIM, ", %d peer%s", n->peers, n->peers == 1 ? "" : "s");
            sl_add(l, S_DIM, ", %.0f ms", n->latency_ms);
        }
    }
    if (s->nnodes > 1) {
        int ready = 0, down = 0;
        for (int i = 0; i < s->nnodes; i++) {
            if (i == s->active) continue;
            if (s->nodes[i].connected && s->nodes[i].synced) ready++;
            else down++;
        }
        sl_add(l, down ? S_YELLOW : S_DIM, " | other nodes: %d ready", ready);
        if (down) sl_add(l, S_YELLOW, ", %d down or not synced", down);
    }
}

// The summary above the table. tui: the first line carries the time on the right, and fits width.
static void summary_lines(lines_t *L, const snap_t *s, int tui, int width)
{
    char s1[64], s2[64];
    sline_t *l = ln_new(L);
    uptime_str(g_start ? s->now - g_start : 0, s1, sizeof s1);
    hash_str(s->ours, s2, sizeof s2);
    sl_add(l, S_BYELLOW, "%smercabridge %s", tui ? " " : "", MB_VER);
    sl_add(l, S_NONE, " | up %s | height %llu | %d rig%s online", s1, s->height, s->nrig, s->nrig == 1 ? "" : "s");
    int unmeasured = cfg.solo_mining && s->ours <= 0; // solo difficulty: no shares, so no hashrate to show
    if (!unmeasured) {
        sl_add(l, S_NONE, " | %s over 1 h", s2);
        if (s->net_rate > 0) sl_add(l, S_NONE, " | %.1f%% of the network", 100.0 * s->ours / s->net_rate);
    }
    if (tui) {
        struct tm tm;
        localtime_r(&s->now, &tm);
        char right[200];
        snprintf(right, sizeof right, "stratum %s  %02d:%02d:%02d ", cfg.listen, tm.tm_hour, tm.tm_min, tm.tm_sec);
        int gap = width - l->n - (int)strlen(right);
        if (gap >= 2) sl_add(l, S_DIM, "%*s%s", gap, "", right);
    } else {
        ln_new(L); // blank line
    }
    const char *pad = tui ? " " : "";

    l = ln_new(L);
    sl_add(l, S_NONE, "%s", pad);
    node_line(l, s);

    l = ln_new(L);
    hash_str(s->net_rate, s1, sizeof s1);
    sl_add(l, S_BOLD, "%sNetwork   ", pad);
    sl_add(l, S_NONE, "%s | difficulty %.6g", s1, s->net_diff);
    if (s->net_rate > 0 && s->net_diff > 0) {
        uptime_str((time_t)(s->net_diff * 4294967296.0 / s->net_rate), s2, sizeof s2);
        sl_add(l, S_NONE, " | a block about every %s", s2);
    }

    l = ln_new(L);
    sl_add(l, S_BOLD, "%sExpected  ", pad);
    if (s->ours > 0 && s->net_diff > 0) {
        double secs = s->net_diff * 4294967296.0 / s->ours;
        uptime_str((time_t)secs, s2, sizeof s2);
        sl_add(l, S_CYAN, "a block about every %s at the 1 h rate, about %.1f a day", s2, 86400.0 / secs);
        sl_add(l, S_NONE, " | %.1f expected since the start, %llu found", s->exp_blk, (unsigned long long)s->found);
    } else if (cfg.solo_mining) {
        sl_add(l, S_NONE, "no estimate on solo difficulty (the bridge cannot measure the rigs' hashrate)");
    } else {
        sl_add(l, S_NONE, "no estimate yet (no shares in the last hour)");
    }

    l = ln_new(L);
    sl_add(l, S_BOLD, "%sBlocks    ", pad);
    sl_add(l, s->found ? S_BGREEN : S_NONE, "found %llu", (unsigned long long)s->found);
    uint64_t refused = s->rd + s->ri + s->ro;
    sl_add(l, refused ? S_BRED : S_NONE, " | refused by the node %llu", (unsigned long long)refused);
    if (refused)
        sl_add(l, S_BRED, " (duplicate %llu, inconclusive %llu%s)  !", (unsigned long long)s->rd,
               (unsigned long long)s->ri, s->oth);
    if (s->last_blk) {
        uptime_str(s->now - s->last_blk, s2, sizeof s2);
        sl_add(l, S_BGREEN, " | last one %s ago by %s", s2, s->last_who);
    }
    if (cfg.show_address) {
        l = ln_new(L);
        sl_add(l, S_BOLD, "%sPayout    ", pad);
        sl_add(l, S_NONE, "%s", cfg.payout_address);
    }

    l = ln_new(L);
    sl_add(l, S_BOLD, "%sMode      ", pad);
    if (cfg.solo_mining)
        sl_add(l, S_NONE, "solo difficulty: rigs report blocks only, so the bridge cannot measure their hashrate");
    else if (cfg.var_diff)
        sl_add(l, S_NONE, "auto-tune, about %g shares a minute per rig", cfg.shares_per_min);
    else
        sl_add(l, S_NONE, "fixed share difficulty %.4g", g_init_diff);
    if (cfg.dev_fee > 0) sl_add(l, S_DIM, " | dev fee %.2f%%", cfg.dev_fee);
}

// The rig table: header, rows (from row first, at most maxrows, 0 = all), total; with_rules puts a rule under the
// header and above the total. Returns how many rows were left out below.
static int table_lines(lines_t *L, const snap_t *s, int width, int first, int maxrows, int with_rules, int tui)
{
    int on[C_N];
    int ncol = table_cols(width, on);
    const char *pad = tui ? " " : "";
    sline_t *l = ln_new(L);
    sl_add(l, S_NONE, "%s", pad);
    table_header(l, on, ncol, s->unit);
    if (with_rules) { l = ln_new(L); sl_rule(l, width); }
    int shown = 0, more = 0;
    if (first > s->nrows) first = s->nrows;
    for (int i = first; i < s->nrows; i++) {
        if (maxrows > 0 && shown >= maxrows) { more = s->nrows - i; break; }
        l = ln_new(L);
        sl_add(l, S_NONE, "%s", pad);
        table_row(l, on, ncol, &s->rows[i], s->div, row_style(&s->rows[i]));
        shown++;
    }
    if (tui) {
        if (s->nrows == 0) {
            l = ln_new(L);
            sl_add(l, S_YELLOW, " no rigs connected yet - point them at this machine, %s", cfg.listen);
            shown++;
        }
        for (; maxrows > 0 && shown < maxrows; shown++) ln_new(L);
        if (more) {
            l = &L->v[L->n - 1];
            l->n = 0;
            sl_add(l, S_DIM, " ... %d more below (Down to scroll)", more);
        }
    }
    if (with_rules) { l = ln_new(L); sl_rule(l, width); }
    l = ln_new(L);
    sl_add(l, S_NONE, "%s", pad);
    table_row(l, on, ncol, &s->all, s->div, S_BOLD);
    return more;
}

// Colour on stdout: color 1 = always, 2 (auto) = in a terminal unless NO_COLOR is set.
static int color_stdout(void)
{
    if (cfg.color == 1) return 1;
    if (cfg.color == 0) return 0;
    const char *nc = getenv("NO_COLOR");
    return isatty(1) && !(nc && nc[0]);
}

// The stats table every 10 s: stdout when print_stats (and the text interface is off), log file when log_stats.
static void print_stats(void)
{
    int to_out = cfg.print_stats && !atomic_load_explicit(&g_tui_on, memory_order_relaxed);
    int to_log = cfg.log_stats && g_logf;
    if (!to_out && !to_log) return;
    snap_t s;
    snap_collect(&s);
    lines_t L = {0};
    summary_lines(&L, &s, 0, 0);
    ln_new(&L);
    table_lines(&L, &s, 0, 0, 0, 0, 0);
    int col = to_out && color_stdout();
    size_t cap = (size_t)L.n * (SL_MAX * 12 + 2) + 4;
    char *plain = (char *)malloc(cap), *colored = col ? (char *)malloc(cap) : NULL;
    if (plain) {
        size_t np = 0, nc = 0;
        plain[np++] = '\n';
        if (colored) colored[nc++] = '\n';
        for (int i = 0; i < L.n; i++) {
            np += sl_emit(&L.v[i], 0, 0, plain + np, cap - np);
            plain[np++] = '\n';
            if (colored) {
                nc += sl_emit(&L.v[i], 0, 1, colored + nc, cap - nc);
                colored[nc++] = '\n';
            }
        }
        plain[np] = 0;
        if (colored) colored[nc] = 0;
        if (to_out) {
            fputs(colored ? colored : plain, stdout);
            fflush(stdout);
        }
        if (to_log) {
            fputs(plain, g_logf);
            fflush(g_logf);
        }
    }
    free(plain);
    free(colored);
    ln_free(&L);
    snap_free(&s);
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
    nodeaddr_t na;
    int ai = node_active(&na, NULL);
    logf_("status: conns=%d workers=%d acc=%llu blocks=%llu checks=%llu (%.1f H/s) height=%llu job=%s node=%s",
          g_conncount, nw, (unsigned long long)acc, (unsigned long long)blk,
          (unsigned long long)chk, chk ? 1e9 / ((double)ns / (double)chk) : 0.0,
          (unsigned long long)height, jid, ai >= 0 ? na.show : "none");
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
        ip_to_str(w->ip, ip, sizeof ip);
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
    {
        node_t nl[MAX_NODES];
        int act = -1;
        int nn = nodes_copy(nl, &act);
        PROM("# HELP mca_node_up The node answers RPC calls.\n");
        PROM("# TYPE mca_node_up gauge\n");
        PROM("# HELP mca_node_synced The node can hand out work (synced, has peers).\n");
        PROM("# TYPE mca_node_synced gauge\n");
        PROM("# HELP mca_node_active The bridge mines on this node.\n");
        PROM("# TYPE mca_node_active gauge\n");
        PROM("# HELP mca_node_latency_seconds Time of the last health check call.\n");
        PROM("# TYPE mca_node_latency_seconds gauge\n");
        for (int i = 0; i < nn; i++) {
            char role[16];
            node_role(i, role, sizeof role);
            for (char *q = role; *q; q++)
                if (*q == ' ') *q = '_';
            PROM("mca_node_up{node=\"%s\",role=\"%s\"} %d\n", nl[i].a.show, role, nl[i].connected);
            PROM("mca_node_synced{node=\"%s\",role=\"%s\"} %d\n", nl[i].a.show, role, nl[i].synced);
            PROM("mca_node_active{node=\"%s\",role=\"%s\"} %d\n", nl[i].a.show, role, i == act);
            PROM("mca_node_latency_seconds{node=\"%s\",role=\"%s\"} %.4f\n", nl[i].a.show, role,
                 nl[i].latency_ms / 1000.0);
        }
        pthread_mutex_lock(&g_nodel);
        unsigned long long sw = g_node_switches;
        pthread_mutex_unlock(&g_nodel);
        PROM("# HELP mca_node_switches_total Times the bridge changed the node it mines on.\n");
        PROM("# TYPE mca_node_switches_total counter\n");
        PROM("mca_node_switches_total %llu\n", sw);
        PROM("# HELP mca_solo_mining Miners get the network difficulty (1) or a share difficulty (0).\n");
        PROM("# TYPE mca_solo_mining gauge\n");
        PROM("mca_solo_mining %d\n", cfg.solo_mining ? 1 : 0);
    }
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

    // /readyz (or /healthz): 200 while the bridge has a synced node and work to hand out, 503 otherwise.
    if (!strncmp(rq, "GET /readyz", 11) || !strncmp(rq, "GET /healthz", 12)) {
        char why[160] = "ready";
        int ok = 1;
        node_t nl[MAX_NODES];
        int act = -1;
        nodes_copy(nl, &act);
        if (act < 0) { ok = 0; snprintf(why, sizeof why, "not ready: no node is answering"); }
        else if (!nl[act].synced) { ok = 0; snprintf(why, sizeof why, "not ready: node %s: %s", nl[act].a.show, nl[act].err); }
        pthread_mutex_lock(&g_joblock);
        int havejob = g_cur != NULL;
        pthread_mutex_unlock(&g_joblock);
        if (ok && !havejob) { ok = 0; snprintf(why, sizeof why, "not ready: no work from the node yet"); }
        char resp[512];
        int n = snprintf(resp, sizeof resp,
                         "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s\n",
                         ok ? "200 OK" : "503 Service Unavailable", strlen(why) + 1, why);
        (void)send(cfd, resp, (size_t)n, MSG_NOSIGNAL);
        close(cfd);
        return;
    }

    size_t cap = 16384 + (size_t)1200 * (size_t)cfg.max_workers;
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
            conn_close_fd(c);
            if (c->wk) {
                pthread_mutex_lock(&g_wkl);
                c->wk->disconnects++;
                pthread_mutex_unlock(&g_wkl);
            }
            conn_unlink(c);
            c = nx;
            continue;
        }
        // A rig on solo difficulty only speaks when it finds a block, which can be hours apart: silence means
        // nothing there, and a dead connection is found by the TCP keepalive instead (set in conn_accept).
        int quiet_ok = atomic_load_explicit(&g_solo, memory_order_relaxed) && !c->fixed;
        if (c->subscribed && c->authorized && !quiet_ok &&
            now - c->last_rx > (time_t)cfg.idle_timeout_s) {
            logf_("worker %s: idle timeout (%d s), closing",
                  c->worker[0] ? c->worker : "-", cfg.idle_timeout_s);
            c->dead = 1;
            conn_close_fd(c);
        } else if (c->partial_since && now - c->partial_since > (time_t)cfg.stall_timeout_s) {
            logf_("worker %s: stalled (no complete input for %d s), closing",
                  c->worker[0] ? c->worker : "-", cfg.stall_timeout_s);
            c->dead = 1;
            conn_close_fd(c);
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
        if (cfg.log_stats && cfg.var_diff_stats) vardiff_stats();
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

// Long-polls getblocktemplate on the node in use; publishes a new job on tip change (clean push
// with set_difficulty) or on a same-tip template refresh (at most once per
// 15 s). Errors back off 5/10/15 -> 30 s and drop the longpollid. When the node in use changes, the long poll on
// the old node is dropped and the next call goes to the new one at once.
static void *poller_thread(void *arg)
{
    (void)arg;
    char *lp = NULL;
    uint8_t last_prev[32];
    int have_last = 0;
    time_t last_rate = 0;
    int backoff = 0;
    unsigned last_gen = 0;
    int waited = 0;

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        nodeaddr_t na;
        unsigned gen = 0;
        if (node_active(&na, &gen) < 0) {
            if (waited++ % 30 == 0) logf_("no node is answering: mining is paused until one is back");
            sleep(1);
            continue;
        }
        waited = 0;
        if (gen != last_gen) {
            if (last_gen) logf_("getting work from node %s", na.show);
            last_gen = gen;
            free(lp);
            lp = NULL; // a long poll id belongs to one node
            backoff = 0;
            last_rate = 0;
        }
        char params[256];
        if (lp)
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"],\"longpollid\":\"%s\"}]", lp);
        else
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"]}]");

        jnode *root = NULL;
        char *err = NULL;
        if (rpc_call_to(&na, gen, 0, "getblocktemplate", params, &root, &err) < 0) {
            if (lp && err && strstr(err, "timeout")) { // a long poll that ran out with no new block: ask again at once
                free(err);
                continue;
            }
            if (atomic_load_explicit(&g_node_gen, memory_order_relaxed) != gen) { // left this node: go on with the new one
                free(err);
                continue;
            }
            logf_("getblocktemplate failed on %s: %s", na.show, err ? err : "?");
            free(err);
            free(lp); lp = NULL; // stale longpollid: ask for a fresh one
            int d = backoff < 3 ? (backoff + 1) * 5 : 30;
            if (backoff < 3) backoff++;
            for (int i = 0; i < d * 10 && !atomic_load_explicit(&g_stop, memory_order_relaxed) &&
                            atomic_load_explicit(&g_node_gen, memory_order_relaxed) == gen; i++)
                usleep(100000);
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
                j->seen = seen_new();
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
                    publish_job(j, 1);
                else if (repush && time(NULL) - cur_made >= 15)
                    publish_job(j, 0);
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

// ---------------------------------------------------------------- live settings (from the text interface)

// The text interface never writes cfg itself: it hands a full copy over here, and the event loop (which owns cfg)
// takes the values that work without a restart.
static pthread_mutex_t g_cfgreq_l = PTHREAD_MUTEX_INITIALIZER;
static cfg_t g_cfgreq;
static atomic_int g_cfgreq_pending = 0;

static void cfg_request(const cfg_t *n)
{
    pthread_mutex_lock(&g_cfgreq_l);
    g_cfgreq = *n;
    atomic_store_explicit(&g_cfgreq_pending, 1, memory_order_release);
    pthread_mutex_unlock(&g_cfgreq_l);
}

// The share difficulty a new connection starts with: init_share_diff, or (0 = auto) the old rule of
// 60 * network rate / (2^32 * shares_per_min); never below min_share_diff.
static double init_diff_effective(void)
{
    double d = cfg.init_share_diff;
    if (d <= 0) {
        pthread_mutex_lock(&g_statl);
        double rate = g_net_rate;
        pthread_mutex_unlock(&g_statl);
        d = rate > 0 && cfg.shares_per_min > 0 ? 60.0 * rate / (4294967296.0 * cfg.shares_per_min) : cfg.min_share_diff;
    }
    return d < cfg.min_share_diff ? cfg.min_share_diff : d;
}

static void cfg_apply_pending(void)
{
    if (!atomic_load_explicit(&g_cfgreq_pending, memory_order_acquire)) return;
    cfg_t n;
    pthread_mutex_lock(&g_cfgreq_l);
    n = g_cfgreq;
    atomic_store_explicit(&g_cfgreq_pending, 0, memory_order_relaxed);
    pthread_mutex_unlock(&g_cfgreq_l);

    cfg_t old = cfg;
    cfg.var_diff = n.var_diff;
    cfg.shares_per_min = n.shares_per_min;
    cfg.init_share_diff = n.init_share_diff;
    cfg.min_share_diff = n.min_share_diff;
    cfg.solo_mining = n.solo_mining;
    cfg.rolling_stats = n.rolling_stats;
    cfg.remove_disconnected = n.remove_disconnected;
    cfg.var_diff_stats = n.var_diff_stats;
    cfg.log_stats = n.log_stats;
    cfg.print_stats = n.print_stats;
    cfg.color = n.color;

    if (strcmp(old.rpc_url, n.rpc_url) || old.nbackup != n.nbackup ||
        memcmp(old.backup_nodes, n.backup_nodes, sizeof n.backup_nodes) != 0) {
        memcpy(cfg.rpc_url, n.rpc_url, sizeof cfg.rpc_url);
        memcpy(cfg.backup_nodes, n.backup_nodes, sizeof cfg.backup_nodes);
        cfg.nbackup = n.nbackup;
        nodes_set(cfg.rpc_url, cfg.backup_nodes, cfg.nbackup);
        logf_("settings: node list changed (main + %d backup%s)", cfg.nbackup, cfg.nbackup == 1 ? "" : "s");
    }

    if (old.var_diff != cfg.var_diff || old.solo_mining != cfg.solo_mining || old.init_share_diff != cfg.init_share_diff ||
        old.min_share_diff != cfg.min_share_diff || old.shares_per_min != cfg.shares_per_min) {
        g_init_diff = init_diff_effective();
        atomic_store_explicit(&g_solo, cfg.solo_mining ? 1 : 0, memory_order_relaxed);
        // Back to the starting difficulty when solo ends, or when auto-tune is off and the starting value changed.
        int reset = (old.solo_mining && !cfg.solo_mining) ||
                    (!cfg.var_diff && !cfg.solo_mining && (old.var_diff || old.init_share_diff != cfg.init_share_diff));
        int push = reset || old.solo_mining != cfg.solo_mining;
        pthread_mutex_lock(&g_conl_lock);
        for (conn_t *c = g_conl; c; c = c->next) {
            if (c->dead || !c->authorized || c->fixed) continue;
            if (reset) {
                c->prev_diff = c->diff;
                c->diff = g_init_diff;
                if (cfg.var_diff && c->wk) { // back to what auto-tune had found for this rig
                    pthread_mutex_lock(&g_wkl);
                    if (c->wk->tuned_diff >= cfg.min_share_diff) c->diff = c->wk->tuned_diff;
                    pthread_mutex_unlock(&g_wkl);
                }
            } else if (!cfg.solo_mining && c->diff < cfg.min_share_diff) {
                c->prev_diff = c->diff;
                c->diff = cfg.min_share_diff;
                push = 1;
            }
        }
        pthread_mutex_unlock(&g_conl_lock);
        if (push) {
            pthread_mutex_lock(&g_joblock);
            if (g_cur) push_job(g_cur, 0, 1, NULL); // new difficulty to every rig (solo: the network's)
            pthread_mutex_unlock(&g_joblock);
        }
        if (cfg.solo_mining) logf_("settings: solo difficulty (rigs report blocks only)");
        else if (cfg.var_diff) logf_("settings: auto-tune, %g shares a minute per rig", cfg.shares_per_min);
        else logf_("settings: fixed share difficulty %.4g", g_init_diff);
    }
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
        cfg_apply_pending();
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

static char g_cfgpath[512];          // the config file the bridge read, and writes when W is pressed in the settings
static char g_override[64][40];      // keys set by the environment or command line (they win over the file)
static int g_noverride = 0;
// Logins and the payout address are written back to the config file only if they were read from it (so a
// password kept in the environment never ends up in a file because someone pressed W).
enum { SEC_USER, SEC_PASS, SEC_COOKIE, SEC_PAYOUT, SEC_URL, SEC_N };
static int g_secret_in_file[SEC_N];

static int parse_bool(const char *v)
{
    if (!strcasecmp(v, "true") || !strcasecmp(v, "yes") || !strcasecmp(v, "on")) return 1;
    if (!strcasecmp(v, "false") || !strcasecmp(v, "no") || !strcasecmp(v, "off") || !v[0]) return 0;
    return atoi(v) != 0;
}

static void note_override(const char *key)
{
    for (int i = 0; i < g_noverride; i++)
        if (!strcmp(g_override[i], key)) return;
    if (g_noverride < 64) snprintf(g_override[g_noverride++], sizeof g_override[0], "%s", key);
}

// Removes quotes ("..." with \" and \\, or '...') or a trailing # comment and spaces. In place.
static void cfg_value(char *v)
{
    while (*v == ' ' || *v == '\t') memmove(v, v + 1, strlen(v));
    if (v[0] == '"' || v[0] == '\'') {
        char q = v[0];
        size_t o = 0;
        for (size_t i = 1; v[i]; i++) {
            if (q == '"' && v[i] == '\\' && v[i + 1]) { v[o++] = v[++i]; continue; }
            if (v[i] == q) break;
            v[o++] = v[i];
        }
        v[o] = 0;
        return;
    }
    char *cm = strstr(v, " #");
    if (v[0] == '#') cm = v;
    if (!cm) cm = strstr(v, "\t#");
    if (cm) *cm = 0;
    size_t n = strlen(v);
    while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t' || v[n - 1] == '\r' || v[n - 1] == '\n')) v[--n] = 0;
}

static void cfg_add_backup(const char *item)
{
    char v[256];
    snprintf(v, sizeof v, "%s", item);
    cfg_value(v);
    if (!v[0]) return;
    if (cfg.nbackup >= MAX_NODES - 1) {
        logf_("backup_nodes: at most %d backup nodes, %s left out", MAX_NODES - 1, v);
        return;
    }
    snprintf(cfg.backup_nodes[cfg.nbackup++], sizeof cfg.backup_nodes[0], "%s", v);
}

// backup_nodes as one value: "a, b" or "[a, b]" (replaces the list).
static void cfg_set_backups(const char *val)
{
    cfg.nbackup = 0;
    char buf[2048];
    snprintf(buf, sizeof buf, "%s", val);
    char *p = buf;
    while (*p == ' ') p++;
    if (*p == '[') {
        p++;
        char *e = strrchr(p, ']');
        if (e) *e = 0;
    }
    char *save = NULL;
    for (char *tok = strtok_r(p, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) cfg_add_backup(tok);
}

// Apply one key/value pair (config file, environment "<env>" or command line "<cli>").
static void cfg_set_kv(const char *key, const char *val, const char *path, int lineno)
{
    int from_file = path && path[0] != '<';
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
        snprintf(cfg.listen, sizeof cfg.listen, "%s:%d", host, atoi(val[0] == ':' ? val + 1 : val));
    }
    else if (!strcmp(key, "prom_port"))        cfg.prom_port = atoi(val);
    else if (!strcmp(key, "prom_host"))        snprintf(cfg.prom_host, sizeof cfg.prom_host, "%s", val);
    else if (!strcmp(key, "print_stats"))      cfg.print_stats = parse_bool(val);
    else if (!strcmp(key, "log_stats"))        cfg.log_stats = parse_bool(val);
    else if (!strcmp(key, "show_address"))     cfg.show_address = parse_bool(val);
    else if (!strcmp(key, "min_share_diff"))   cfg.min_share_diff = strtod(val, NULL);
    else if (!strcmp(key, "init_share_diff"))  cfg.init_share_diff = !strcasecmp(val, "auto") ? 0 : strtod(val, NULL);
    else if (!strcmp(key, "dev_fee"))          cfg.dev_fee = strtod(val, NULL);
    else if (!strcmp(key, "shares_per_min"))   cfg.shares_per_min = strtod(val, NULL);
    else if (!strcmp(key, "var_diff") || !strcmp(key, "auto_tune")) cfg.var_diff = parse_bool(val);
    else if (!strcmp(key, "extranonce_size"))  cfg.en2sz = atoi(val);
    else if (!strcmp(key, "max_workers"))      cfg.max_workers = atoi(val);
    else if (!strcmp(key, "max_conns_per_ip")) cfg.max_conns_per_ip = atoi(val);
    else if (!strcmp(key, "idle_timeout_s"))   cfg.idle_timeout_s = atoi(val);
    else if (!strcmp(key, "stall_timeout_s"))  cfg.stall_timeout_s = atoi(val);
    else if (!strcmp(key, "verifier_threads")) cfg.verifier_threads = atoi(val);
    else if (!strcmp(key, "share_queue"))      cfg.share_queue = atoi(val);
    else if (!strcmp(key, "poll_timeout"))     cfg.poll_timeout = atoi(val);
    else if (!strcmp(key, "rpc_url")) {
        snprintf(cfg.rpc_url, sizeof cfg.rpc_url, "%s", val);
        if (from_file) g_secret_in_file[SEC_URL] = 1;
    }
    else if (!strcmp(key, "rpc_cookie_file") || !strcmp(key, "rpc_cookie")) {
        snprintf(cfg.rpc_cookie, sizeof cfg.rpc_cookie, "%s", val);
        if (from_file) g_secret_in_file[SEC_COOKIE] = 1;
    }
    else if (!strcmp(key, "rpc_user")) {
        snprintf(cfg.rpc_user, sizeof cfg.rpc_user, "%s", val);
        if (from_file) g_secret_in_file[SEC_USER] = 1;
    }
    else if (!strcmp(key, "rpc_pass")) {
        snprintf(cfg.rpc_pass, sizeof cfg.rpc_pass, "%s", val);
        if (from_file) g_secret_in_file[SEC_PASS] = 1;
    }
    else if (!strcmp(key, "payout_address")) {
        snprintf(cfg.payout_address, sizeof cfg.payout_address, "%s", val);
        if (from_file) g_secret_in_file[SEC_PAYOUT] = 1;
    }
    else if (!strcmp(key, "backup_nodes"))     cfg_set_backups(val);
    else if (!strcmp(key, "solo_mining"))      cfg.solo_mining = parse_bool(val);
    else if (!strcmp(key, "rolling_stats"))    cfg.rolling_stats = parse_bool(val);
    else if (!strcmp(key, "var_diff_stats"))   cfg.var_diff_stats = parse_bool(val);
    else if (!strcmp(key, "remove_disconnected_from_stats")) cfg.remove_disconnected = parse_bool(val);
    else if (!strcmp(key, "tui"))              cfg.tui = parse_bool(val);
    else if (!strcmp(key, "color") || !strcmp(key, "colour"))
        cfg.color = !strcasecmp(val, "auto") ? 2 : parse_bool(val);
    else if (!strcmp(key, "log_to_file"))      snprintf(g_logfile, sizeof g_logfile, "%s", val);
    else if (!strcmp(key, "log_dir"))          snprintf(g_logdir, sizeof g_logdir, "%s", val);
    else if (!strcmp(key, "block_dir"))        snprintf(g_blockdir, sizeof g_blockdir, "%s", val);
    else {
        logf_("config %s:%d: unknown key %s (ignored)", path, lineno, key);
        return;
    }
    if (!from_file) note_override(key);
}

// config.yaml style: "key: value" ("key = value" also accepted), '#' comments, quoted values, and lists
// ("key:" followed by "  - item" lines, or "key: [a, b]", or "key: a, b").
static int cfg_parse_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        logf_("cannot open config file %s: %s", path, strerror(errno));
        return -1;
    }
    char line[2048];
    char listkey[64] = "";
    int lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == 0 || *p == '\n' || *p == '\r') continue;
        if (*p == '-' && (p[1] == ' ' || p[1] == '\t')) {
            if (!strcmp(listkey, "backup_nodes")) cfg_add_backup(p + 2);
            else logf_("config %s:%d: list item outside a list (ignored)", path, lineno);
            continue;
        }
        listkey[0] = 0;
        char *eq = p + strcspn(p, ":=");
        if (!*eq) {
            logf_("config %s:%d: expected key: value", path, lineno);
            continue;
        }
        *eq = 0;
        char *key = p;
        char *val = eq + 1;
        size_t kl = strlen(key);
        while (kl > 0 && (key[kl - 1] == ' ' || key[kl - 1] == '\t')) key[--kl] = 0;
        cfg_value(val);
        if (!val[0]) {
            snprintf(listkey, sizeof listkey, "%.63s", key); // a list may follow
            if (!strcmp(key, "backup_nodes")) { cfg.nbackup = 0; continue; }
        }
        cfg_set_kv(key, val, path, lineno);
    }
    fclose(f);
    // Credentials in a world-readable config file: refuse to start.
    int creds = cfg.rpc_pass[0] || cfg.rpc_user[0] || cfg.rpc_cookie[0];
    for (int i = 0; i < cfg.nbackup; i++)
        if (strchr(cfg.backup_nodes[i], '@')) creds = 1;
    if (strchr(cfg.rpc_url, '@')) creds = 1;
    if (creds) {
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
// Every config key can come from MCA_<KEY> (upper-cased).
static void cfg_apply_env(void)
{
    static const char *keys[] = {
        "listen", "stratum_port", "prom_port", "prom_host", "print_stats",
        "log_stats", "show_address", "min_share_diff", "init_share_diff",
        "shares_per_min", "var_diff", "auto_tune", "extranonce_size", "max_workers",
        "max_conns_per_ip", "idle_timeout_s", "stall_timeout_s",
        "verifier_threads", "share_queue", "poll_timeout", "rpc_url",
        "rpc_cookie_file", "rpc_cookie", "rpc_user", "rpc_pass",
        "payout_address", "log_to_file", "log_dir", "block_dir",
        "dev_fee", "backup_nodes", "solo_mining", "rolling_stats", "var_diff_stats",
        "remove_disconnected_from_stats", "tui", "color",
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

// A value for the config file: quoted when it would not read back as it is.
static void yval(FILE *f, const char *v)
{
    size_t n = strlen(v);
    int q = n == 0 || strpbrk(v, "#\"'\\") || v[0] == ' ' || v[n - 1] == ' ' || v[0] == '-' || v[0] == '[';
    if (!q) { fputs(v, f); return; }
    fputc('"', f);
    for (const char *p = v; *p; p++) {
        if (*p == '"' || *p == '\\') fputc('\\', f);
        fputc(*p, f);
    }
    fputc('"', f);
}

static void ysecret(FILE *f, const char *key, const char *val, int in_file, const char *envname)
{
    if (in_file) {
        fprintf(f, "%s: ", key);
        yval(f, val);
        fputc('\n', f);
    } else if (val[0]) {
        fprintf(f, "# %s: set by the environment (%s) or the command line; not written here\n", key, envname);
    } else {
        fprintf(f, "# %s:\n", key);
    }
}

// Writes the settings to path as a commented config file (mode 0600: it may hold node logins). The file it
// replaces is kept once as <path>.bak. Returns 0, or -1 with the reason in msg.
static int cfg_save(const cfg_t *c, const char *path, char *msg, size_t msgn)
{
    if (!path || !path[0]) { snprintf(msg, msgn, "no config file path"); return -1; }
    char bak[600], tmp[600];
    snprintf(bak, sizeof bak, "%s.bak", path);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    struct stat st;
    if (stat(bak, &st) != 0 && stat(path, &st) == 0) { // keep the first version once
        FILE *in = fopen(path, "r");
        int bfd = open(bak, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (in && bfd >= 0) {
            char buf[4096];
            size_t k;
            while ((k = fread(buf, 1, sizeof buf, in)) > 0)
                if (write(bfd, buf, k) != (ssize_t)k) break;
        }
        if (in) fclose(in);
        if (bfd >= 0) close(bfd);
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { snprintf(msg, msgn, "cannot write %.200s: %s", tmp, strerror(errno)); return -1; }
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); snprintf(msg, msgn, "cannot write %.200s", tmp); return -1; }
    fprintf(f, "# mercabridge %s configuration. Written by the bridge (W in the settings screen); the comments are\n", MB_VER);
    fprintf(f, "# written again on every save. Any key can also be set in the environment as MCA_<KEY>\n");
    fprintf(f, "# (for example MCA_RPC_URL); the environment wins over this file, the command line over both.\n\n");

    fprintf(f, "# --- node ---------------------------------------------------------------------\n");
    fprintf(f, "# rpc_url: the Mercatura node the bridge mines on (JSON-RPC; mainnet port 27776).\n");
    ysecret(f, "rpc_url", c->rpc_url, g_secret_in_file[SEC_URL], "MCA_RPC_URL");
    fprintf(f, "# How the bridge logs in to the node: rpc_cookie (the node's .cookie file, read again on\n");
    fprintf(f, "# every call) or rpc_user + rpc_pass.\n");
    ysecret(f, "rpc_cookie", c->rpc_cookie, g_secret_in_file[SEC_COOKIE], "MCA_RPC_COOKIE");
    ysecret(f, "rpc_user", c->rpc_user, g_secret_in_file[SEC_USER], "MCA_RPC_USER");
    ysecret(f, "rpc_pass", c->rpc_pass, g_secret_in_file[SEC_PASS], "MCA_RPC_PASS");
    fprintf(f, "# backup_nodes: used in this order when the node above is down or not synced; the bridge goes\n");
    fprintf(f, "# back up the list once a node there is healthy again. A node on another machine needs its own\n");
    fprintf(f, "# login in the URL (rpcauth on that node): http://user:password@192.168.1.20:27776\n");
    if (c->nbackup == 0) {
        fprintf(f, "backup_nodes: []\n");
        fprintf(f, "#  - http://user:password@192.168.1.20:27776\n");
    } else {
        fprintf(f, "backup_nodes:\n");
        for (int i = 0; i < c->nbackup; i++) {
            fprintf(f, "  - ");
            yval(f, c->backup_nodes[i]);
            fputc('\n', f);
        }
    }
    fprintf(f, "# payout_address: your MCA address; every block pays here (checked against the node at start).\n");
    ysecret(f, "payout_address", c->payout_address, g_secret_in_file[SEC_PAYOUT], "MCA_PAYOUT_ADDRESS");

    fprintf(f, "\n# --- miners ---------------------------------------------------------------------\n");
    fprintf(f, "# listen: the address and port your rigs connect to. Needs a restart.\n");
    fprintf(f, "listen: %s\n", c->listen);
    fprintf(f, "# var_diff (auto_tune): the bridge picks each rig's share difficulty so that it sends about\n");
    fprintf(f, "# shares_per_min shares a minute. Off: every rig keeps init_share_diff.\n");
    fprintf(f, "var_diff: %s\n", c->var_diff ? "true" : "false");
    fprintf(f, "shares_per_min: %g\n", c->shares_per_min);
    fprintf(f, "# init_share_diff: the share difficulty a rig starts with. 0 = worked out from the network rate.\n");
    fprintf(f, "# Units: 1.0 = 2^32 hashes per share.\n");
    fprintf(f, "init_share_diff: %g\n", c->init_share_diff);
    fprintf(f, "# min_share_diff: the lowest share difficulty the bridge will use.\n");
    fprintf(f, "min_share_diff: %g\n", c->min_share_diff);
    fprintf(f, "# solo_mining: rigs get the network difficulty, so they only report blocks. Blocks are found and\n");
    fprintf(f, "# sent to the node the same either way; off gives steady hashrate readings.\n");
    fprintf(f, "solo_mining: %s\n", c->solo_mining ? "true" : "false");
    fprintf(f, "# extranonce_size: extranonce2 bytes, 1..8. Needs a restart.\n");
    fprintf(f, "extranonce_size: %d\n", c->en2sz);
    fprintf(f, "# dev_fee: percent of each block reward paid to the developer (0 = off). Needs a restart.\n");
    fprintf(f, "dev_fee: %g\n", c->dev_fee);

    fprintf(f, "\n# --- limits and timeouts (need a restart) ------------------------------------------\n");
    fprintf(f, "max_workers: %d\n", c->max_workers);
    fprintf(f, "max_conns_per_ip: %d\n", c->max_conns_per_ip);
    fprintf(f, "idle_timeout_s: %d\n", c->idle_timeout_s);
    fprintf(f, "stall_timeout_s: %d\n", c->stall_timeout_s);
    fprintf(f, "verifier_threads: %d\n", c->verifier_threads);
    fprintf(f, "share_queue: %d\n", c->share_queue);
    fprintf(f, "poll_timeout: %d\n", c->poll_timeout);

    fprintf(f, "\n# --- screen, log and metrics ----------------------------------------------------\n");
    fprintf(f, "# tui: full-screen text interface when started in a terminal. Under systemd or a pipe the\n");
    fprintf(f, "# bridge prints the plain stats table instead.\n");
    fprintf(f, "tui: %s\n", c->tui ? "true" : "false");
    fprintf(f, "# color: auto (in a terminal, unless NO_COLOR is set), true or false.\n");
    fprintf(f, "color: %s\n", c->color == 2 ? "auto" : c->color ? "true" : "false");
    fprintf(f, "# print_stats: the stats table on the screen every 10 s (when the text interface is off).\n");
    fprintf(f, "print_stats: %s\n", c->print_stats ? "true" : "false");
    fprintf(f, "# log_stats: the stats table in the log file every 10 s.\n");
    fprintf(f, "log_stats: %s\n", c->log_stats ? "true" : "false");
    fprintf(f, "# rolling_stats: share counts in the table cover the last 24 h instead of since the start.\n");
    fprintf(f, "rolling_stats: %s\n", c->rolling_stats ? "true" : "false");
    fprintf(f, "# var_diff_stats: log every share difficulty change and the vardiff table.\n");
    fprintf(f, "var_diff_stats: %s\n", c->var_diff_stats ? "true" : "false");
    fprintf(f, "# remove_disconnected_from_stats: drop a rig's row when it disconnects (otherwise it stays a day).\n");
    fprintf(f, "remove_disconnected_from_stats: %s\n", c->remove_disconnected ? "true" : "false");
    fprintf(f, "# show_address: print the full payout address in the log and on the screen.\n");
    fprintf(f, "show_address: %s\n", c->show_address ? "true" : "false");
    fprintf(f, "# prom_host / prom_port: Prometheus metrics and /readyz (prom_port 0 = off). Needs a restart.\n");
    fprintf(f, "prom_host: %s\n", c->prom_host);
    fprintf(f, "prom_port: %d\n", c->prom_port);
    fprintf(f, "# log_dir: where mercabridge.log goes; block_dir: where refused blocks are saved.\n");
    fprintf(f, "log_dir: ");
    yval(f, g_logdir);
    fputc('\n', f);
    if (g_logfile[0]) { fprintf(f, "log_to_file: "); yval(f, g_logfile); fputc('\n', f); }
    if (g_blockdir[0]) { fprintf(f, "block_dir: "); yval(f, g_blockdir); fputc('\n', f); }
    if (fclose(f) != 0) { snprintf(msg, msgn, "cannot write %.200s", tmp); unlink(tmp); return -1; }
    if (rename(tmp, path) != 0) {
        snprintf(msg, msgn, "cannot replace %.200s: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    snprintf(msg, msgn, "saved to %.200s", path);
    if (g_noverride) {
        size_t ml = strlen(msg);
        snprintf(msg + ml, msgn - ml, " (the environment or command line also sets");
        for (int i = 0; i < g_noverride && strlen(msg) + 40 < msgn; i++) {
            ml = strlen(msg);
            snprintf(msg + ml, msgn - ml, "%s %.39s", i ? "," : "", g_override[i]);
        }
        ml = strlen(msg);
        snprintf(msg + ml, msgn - ml, ", and wins)");
    }
    return 0;
}

// ---------------------------------------------------------------- text interface: settings

enum { T_BOOL, T_INT, T_DBL, T_STR, T_URL, T_NODES, T_COLOR, T_INIT };

typedef struct {
    const char *key, *label;
    int level;   // 0 = changes whether or how well you mine, 1 = changes readings or load, 2 = the screen or log only
    int restart; // takes effect after a restart
    int type;
    const char *about, *matters;
} sitem_t;

static const int LEVEL_STYLE[3] = { S_BRED, S_BYELLOW, S_GREEN };

static const sitem_t SITEMS[] = {
    {"var_diff", "Auto-tune share difficulty", 1, 0, T_BOOL,
     "Your rigs report their work to the bridge as 'shares'. The share difficulty decides how much work goes into "
     "each one. With auto-tune on, the bridge sets it for every rig by itself, so a small rig and a big rig both "
     "report a few times a minute. Every share is checked for a block whatever its difficulty, so no block is ever "
     "missed because of it. Off: every rig uses the 'Starting share difficulty' below and keeps it.",
     "Only affects the hashrate readings and the bridge's CPU use, not what you earn. Leave it on."},
    {"shares_per_min", "Shares per minute to aim for", 1, 0, T_INT,
     "How often each rig reports in, when auto-tune is on. The bridge works out a rig's hashrate by counting its "
     "shares, like timing a runner by counting laps: more shares give steadier numbers sooner. Each share costs the "
     "bridge one MercaHash check, about 30 milliseconds of CPU, so 20 a minute from a few rigs is light; hundreds "
     "of rigs at 60 a minute would need more verifier threads.",
     "Only affects how smooth the hashrate numbers are and the bridge's CPU use, not what you earn. 10-30 is good."},
    {"init_share_diff", "Starting share difficulty", 1, 0, T_INIT,
     "The share difficulty a rig gets the moment it connects. auto works it out from the network's hashrate. With "
     "auto-tune on, the bridge replaces it within a few minutes, so it hardly matters. With auto-tune off, every rig "
     "keeps it for good: too low and fast rigs flood the bridge with shares, too high and slow rigs show no "
     "hashrate. Difficulty 1 = about 4.29 GH of work per share. Type auto, or a number.",
     "Hardly matters with auto-tune on. Leave it at auto."},
    {"min_share_diff", "Lowest share difficulty", 1, 0, T_DBL,
     "Auto-tune never goes below this, and neither does a miner that asks for its own difficulty (d=<diff> as the "
     "password, or suggest_difficulty). Too low lets a fast rig send far more shares than the bridge needs.",
     "Hardly matters. Leave it at 1e-06."},
    {"solo_mining", "Solo difficulty (blocks only)", 1, 0, T_BOOL,
     "On: rigs get the network difficulty, so they only report results good enough to be a block. The bridge then "
     "hears from each rig a few times a day at most, so the hashrate numbers jump about and take a long time to "
     "settle. Off: rigs also report smaller results (shares), which is what the hashrate numbers come from. Blocks "
     "are found and sent to the node exactly the same either way.",
     "Does not change what you earn. Off gives steady hashrate numbers."},
    {"rpc_url", "Main node", 0, 0, T_URL,
     "The Mercatura node the bridge gets work from and sends your blocks to, as http://address:port (the mainnet "
     "RPC port is 27776). It logs in with the cookie file or rpc_user/rpc_pass from the config. If it is wrong or "
     "down, and there is no working backup node, your rigs sit idle.",
     "Important. Your rigs only mine while this (or a backup) is working and synced."},
    {"backup_nodes", "Backup nodes", 0, 0, T_NODES,
     "Spare nodes, like backup pools in a miner, separated by commas. If the main node stops answering or falls out "
     "of sync, the bridge moves to the first working backup within about 10 seconds, and moves back when the main "
     "node has been healthy for 15 seconds. A node on another machine needs its own login in the URL: "
     "http://user:password@192.168.1.20:27776. Empty = no backup: if the main node fails, mining stops until it is "
     "back.",
     "Worth setting if you have a second node. Keeps you mining when the main node fails."},
    {"dev_fee", "Developer fee (percent)", 0, 1, T_DBL,
     "Part of each block reward paid to the bridge's developer, as a second output of the block's coinbase. "
     "0 = off: then 100% of every block goes to your payout address and nothing else changes. Takes effect after "
     "you save (W) and restart the bridge.",
     "Changes what you earn by this percentage of each block you find."},
    {"rolling_stats", "Share counts cover", 2, 0, T_BOOL,
     "What the Accepted, Stale and Invalid numbers in the rig table count: the last 24 hours, or everything since "
     "the bridge started.",
     "Display only. Changes nothing about mining."},
    {"remove_disconnected_from_stats", "Remove disconnected rigs", 2, 0, T_BOOL,
     "On: a rig's row disappears from the table when it disconnects. Off: it stays for a day, dimmed and marked "
     "offline, so you can see a rig has dropped out.",
     "Display only. Changes nothing about mining."},
    {"var_diff_stats", "Log difficulty changes", 2, 0, T_BOOL,
     "Writes a line in the log each time auto-tune changes a rig's share difficulty, and the vardiff table every "
     "10 seconds. Useful for checking auto-tune; otherwise it just fills the log.",
     "Log only. Changes nothing about mining."},
    {"log_stats", "Stats table in the log file", 2, 0, T_BOOL,
     "Writes the summary and the rig table to the log file every 10 seconds, so you can look back at them later.",
     "Log only. Changes nothing about mining."},
    {"color", "Colours", 2, 0, T_COLOR,
     "Colour on this screen and in the stats table printed to a terminal: green is fine, yellow is worth a look, "
     "red needs attention, dim is not in use. auto = on in a terminal unless NO_COLOR is set. The log file never "
     "gets colour codes.",
     "Display only. Changes nothing about mining."},
    {"listen", "Stratum address and port", 0, 1, T_STR,
     "The address and port your rigs connect to (in a miner: this-machine:port). 0.0.0.0:3333 means port 3333 on "
     "every network address of this machine. If you change it, every rig has to be pointed at the new port. Takes "
     "effect after you save (W) and restart the bridge.",
     "Important. Rigs can only connect here. Only change it if you also change your rigs."},
    {"prom_port", "Prometheus port", 2, 1, T_INT,
     "Serves the bridge's numbers for Prometheus/Grafana dashboards, and /readyz for health checks. 0 = off. Takes "
     "effect after you save (W) and restart the bridge.",
     "Only needed for dashboards or health checks."},
};
#define NSITEMS (int)(sizeof SITEMS / sizeof SITEMS[0])

// A node URL with any login replaced by ***.
static void url_masked(const char *url, char *out, size_t n)
{
    const char *se = strstr(url, "://");
    const char *start = se ? se + 3 : url;
    const char *end = start + strcspn(start, "/");
    const char *at = NULL;
    for (const char *p = start; p < end; p++)
        if (*p == '@') at = p;
    if (!at) snprintf(out, n, "%s", url);
    else snprintf(out, n, "%.*s***@%s", (int)(start - url), url, at + 1);
}

static void sitem_get(const sitem_t *it, const cfg_t *c, char *out, size_t n)
{
    const char *k = it->key;
    out[0] = 0;
    if (!strcmp(k, "var_diff")) snprintf(out, n, "%s", c->var_diff ? "on" : "off");
    else if (!strcmp(k, "shares_per_min")) snprintf(out, n, "%g", c->shares_per_min);
    else if (!strcmp(k, "init_share_diff")) {
        if (c->init_share_diff > 0) snprintf(out, n, "%.4g", c->init_share_diff);
        else snprintf(out, n, "auto (%.4g now)", g_init_diff);
    }
    else if (!strcmp(k, "min_share_diff")) snprintf(out, n, "%.4g", c->min_share_diff);
    else if (!strcmp(k, "solo_mining")) snprintf(out, n, "%s", c->solo_mining ? "on" : "off");
    else if (!strcmp(k, "rpc_url")) url_masked(c->rpc_url, out, n);
    else if (!strcmp(k, "backup_nodes")) {
        if (!c->nbackup) snprintf(out, n, "(none)");
        for (int i = 0; i < c->nbackup; i++) {
            char m[300];
            url_masked(c->backup_nodes[i], m, sizeof m);
            size_t l = strlen(out);
            snprintf(out + l, n - l, "%s%s", i ? ", " : "", m);
        }
    }
    else if (!strcmp(k, "dev_fee")) snprintf(out, n, c->dev_fee > 0 ? "%.2f" : "0 (off)", c->dev_fee);
    else if (!strcmp(k, "rolling_stats")) snprintf(out, n, "%s", c->rolling_stats ? "last 24 h" : "since the start");
    else if (!strcmp(k, "remove_disconnected_from_stats")) snprintf(out, n, "%s", c->remove_disconnected ? "on" : "off");
    else if (!strcmp(k, "var_diff_stats")) snprintf(out, n, "%s", c->var_diff_stats ? "on" : "off");
    else if (!strcmp(k, "log_stats")) snprintf(out, n, "%s", c->log_stats ? "on" : "off");
    else if (!strcmp(k, "color")) snprintf(out, n, "%s", c->color == 2 ? "auto" : c->color ? "on" : "off");
    else if (!strcmp(k, "listen")) snprintf(out, n, "%s", c->listen);
    else if (!strcmp(k, "prom_port")) snprintf(out, n, c->prom_port > 0 ? "%d" : "0 (off)", c->prom_port);
}

static void sitem_toggle(const sitem_t *it, cfg_t *c)
{
    const char *k = it->key;
    if (!strcmp(k, "var_diff")) c->var_diff = !c->var_diff;
    else if (!strcmp(k, "solo_mining")) c->solo_mining = !c->solo_mining;
    else if (!strcmp(k, "rolling_stats")) c->rolling_stats = !c->rolling_stats;
    else if (!strcmp(k, "remove_disconnected_from_stats")) c->remove_disconnected = !c->remove_disconnected;
    else if (!strcmp(k, "var_diff_stats")) c->var_diff_stats = !c->var_diff_stats;
    else if (!strcmp(k, "log_stats")) c->log_stats = !c->log_stats;
    else if (!strcmp(k, "color")) c->color = c->color == 2 ? 1 : c->color == 1 ? 0 : 2;
}

static int is_listen_addr(const char *s)
{
    const char *c = strrchr(s, ':');
    if (!c) return 0;
    char *e;
    long p = strtol(c + 1, &e, 10);
    if (*e || p < 1 || p > 65535) return 0;
    char host[64];
    size_t hl = (size_t)(c - s);
    if (hl == 0) return 1;
    if (hl >= sizeof host) return 0;
    memcpy(host, s, hl);
    host[hl] = 0;
    struct in_addr ia;
    return !strcmp(host, "*") || inet_pton(AF_INET, host, &ia) == 1;
}

// Sets a typed value. Returns 0, or -1 with what to type in err.
static int sitem_set(const sitem_t *it, cfg_t *c, const char *in, char *err, size_t errn)
{
    const char *k = it->key;
    char *e;
    if (!strcmp(k, "shares_per_min")) {
        long v = strtol(in, &e, 10);
        if (*e || v < 1 || v > 600) { snprintf(err, errn, "enter a number from 1 to 600"); return -1; }
        c->shares_per_min = (double)v;
    } else if (!strcmp(k, "init_share_diff")) {
        if (!strcasecmp(in, "auto") || !strcmp(in, "0")) { c->init_share_diff = 0; return 0; }
        double v = strtod(in, &e);
        if (*e || !(v >= 1e-12 && v <= 1e6)) { snprintf(err, errn, "enter auto, or a difficulty such as 0.0001"); return -1; }
        c->init_share_diff = v;
    } else if (!strcmp(k, "min_share_diff")) {
        double v = strtod(in, &e);
        if (*e || !(v >= 1e-12 && v <= 1e3)) { snprintf(err, errn, "enter a difficulty such as 1e-06"); return -1; }
        c->min_share_diff = v;
    } else if (!strcmp(k, "rpc_url")) {
        nodeaddr_t a;
        char pe[120];
        if (strlen(in) >= sizeof c->rpc_url) { snprintf(err, errn, "too long"); return -1; }
        if (node_parse_url(in, &a, pe, sizeof pe) < 0) { snprintf(err, errn, "%s (example: http://127.0.0.1:27776)", pe); return -1; }
        snprintf(c->rpc_url, sizeof c->rpc_url, "%.255s", in);
    } else if (!strcmp(k, "backup_nodes")) {
        char buf[2048], list[MAX_NODES - 1][256];
        int n = 0;
        snprintf(buf, sizeof buf, "%s", in);
        char *save = NULL;
        for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
            nodeaddr_t a;
            char pe[120];
            if (node_parse_url(tok, &a, pe, sizeof pe) < 0) { snprintf(err, errn, "%.60s: %s", tok, pe); return -1; }
            if (n >= MAX_NODES - 1) { snprintf(err, errn, "at most %d backup nodes", MAX_NODES - 1); return -1; }
            snprintf(list[n++], sizeof list[0], "%s", tok);
        }
        memcpy(c->backup_nodes, list, sizeof list);
        for (int i = n; i < MAX_NODES - 1; i++) c->backup_nodes[i][0] = 0;
        c->nbackup = n;
    } else if (!strcmp(k, "dev_fee")) {
        double v = strtod(in, &e);
        if (*e || !(v >= 0 && v <= DEV_FEE_MAX)) { snprintf(err, errn, "enter a percentage from 0 to %g", DEV_FEE_MAX); return -1; }
        c->dev_fee = v;
    } else if (!strcmp(k, "listen")) {
        if (strlen(in) >= sizeof c->listen || !is_listen_addr(in)) { snprintf(err, errn, "enter address:port, for example 0.0.0.0:3333"); return -1; }
        snprintf(c->listen, sizeof c->listen, "%.127s", in);
    } else if (!strcmp(k, "prom_port")) {
        long v = strtol(in, &e, 10);
        if (*e || v < 0 || v > 65535) { snprintf(err, errn, "enter a port, or 0 for off"); return -1; }
        c->prom_port = (int)v;
    }
    return 0;
}

// ---------------------------------------------------------------- text interface: screens and keys

enum { V_MAIN, V_SETTINGS, V_LOG };
enum { K_NONE, K_UP, K_DOWN, K_ENTER, K_ESC, K_BACKSPACE, K_CTRLC, K_PGUP, K_PGDN, K_RUNE };

typedef struct {
    int view, sel, editing, confirm, scroll;
    char edit[512];
    char msg[400];
    int msgbad;
    time_t msgtime;
    cfg_t ui;        // the settings as shown and edited; applied to the running bridge through cfg_request
    int unsaved;
} tui_t;

static void tui_say(tui_t *t, int bad, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void tui_say(tui_t *t, int bad, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t->msg, sizeof t->msg, fmt, ap);
    va_end(ap);
    t->msgbad = bad;
    t->msgtime = time(NULL);
}

static void tui_changed(tui_t *t, const sitem_t *it)
{
    t->unsaved = 1;
    cfg_request(&t->ui);
    if (it->restart) tui_say(t, 0, "changed - press W to save, then restart the bridge for it to take effect");
    else tui_say(t, 0, "applied - press W to keep it after a restart");
}

// Handles one key. Returns 1 when the user stops the bridge.
static int tui_key(tui_t *t, int k, int r)
{
    if (k == K_CTRLC) return 1;
    if (t->confirm) {
        t->confirm = 0;
        if (k == K_RUNE && (r == 'y' || r == 'Y')) return 1;
        t->msg[0] = 0;
        return 0;
    }
    if (t->editing) {
        const sitem_t *it = &SITEMS[t->sel];
        size_t l = strlen(t->edit);
        if (k == K_ESC) t->editing = 0;
        else if (k == K_BACKSPACE) { if (l) t->edit[l - 1] = 0; }
        else if (k == K_ENTER) {
            char err[200], v[512];
            snprintf(v, sizeof v, "%s", t->edit);
            char *p = v;
            while (*p == ' ') p++;
            size_t vl = strlen(p);
            while (vl && p[vl - 1] == ' ') p[--vl] = 0;
            cfg_t tmp = t->ui;
            if (sitem_set(it, &tmp, p, err, sizeof err) < 0) { tui_say(t, 1, "%s", err); return 0; }
            t->ui = tmp;
            t->editing = 0;
            tui_changed(t, it);
        } else if (k == K_RUNE && r >= 32 && r < 127 && l < sizeof t->edit - 1) {
            t->edit[l] = (char)r;
            t->edit[l + 1] = 0;
        }
        return 0;
    }
    int lower = (k == K_RUNE && r >= 'A' && r <= 'Z') ? r + 32 : r;
    if (t->view == V_SETTINGS) {
        if (k == K_UP) t->sel = (t->sel + NSITEMS - 1) % NSITEMS;
        else if (k == K_DOWN) t->sel = (t->sel + 1) % NSITEMS;
        else if (k == K_ENTER || (k == K_RUNE && r == ' ')) {
            const sitem_t *it = &SITEMS[t->sel];
            if (it->type == T_BOOL || it->type == T_COLOR) {
                sitem_toggle(it, &t->ui);
                tui_changed(t, it);
            } else {
                char v[512];
                sitem_get(it, &t->ui, v, sizeof v);
                t->editing = 1;
                // a value with a login (shown as ***) or a placeholder starts empty: type it in full
                if (v[0] == '(' || strstr(v, "***") || !strncmp(v, "auto", 4) || strstr(v, "(off)")) t->edit[0] = 0;
                else snprintf(t->edit, sizeof t->edit, "%s", v);
            }
        } else if (k == K_RUNE && lower == 'w') {
            char m[400];
            if (cfg_save(&t->ui, g_cfgpath, m, sizeof m) < 0) tui_say(t, 1, "could not save: %s", m);
            else {
                t->unsaved = 0;
                tui_say(t, 0, "%s", m);
                logf_("settings %s", m);
            }
        } else if (k == K_ESC || (k == K_RUNE && (lower == 'b' || lower == 's' || lower == 'q'))) {
            t->view = V_MAIN;
        }
    } else if (t->view == V_LOG) {
        if (k == K_UP) t->scroll++;
        else if (k == K_DOWN) { if (t->scroll > 0) t->scroll--; }
        else if (k == K_PGUP) t->scroll += 15;
        else if (k == K_PGDN) { t->scroll -= 15; if (t->scroll < 0) t->scroll = 0; }
        else if (k == K_ESC || (k == K_RUNE && (lower == 'b' || lower == 'l' || lower == 'q'))) {
            t->view = V_MAIN;
            t->scroll = 0;
        }
    } else {
        if (k == K_RUNE && lower == 's') t->view = V_SETTINGS;
        else if (k == K_RUNE && lower == 'l') { t->view = V_LOG; t->scroll = 0; }
        else if (k == K_UP) { if (t->scroll > 0) t->scroll--; }
        else if (k == K_DOWN) t->scroll++;
        else if (k == K_RUNE && lower == 'q') {
            t->confirm = 1;
            tui_say(t, 1, "Stop the bridge? Rigs will lose their connection. Press Y to stop, any other key to carry on.");
        }
    }
    return 0;
}

// Splits the bytes of one read from the terminal into key presses.
static int tui_parse_keys(const unsigned char *b, int n, int *keys, int *runes, int max)
{
    int m = 0;
    for (int i = 0; i < n && m < max; i++) {
        unsigned char c = b[i];
        int k = K_NONE, r = 0;
        if (c == 0x1b) {
            if (i + 2 < n && (b[i + 1] == '[' || b[i + 1] == 'O')) {
                switch (b[i + 2]) {
                case 'A': k = K_UP; break;
                case 'B': k = K_DOWN; break;
                case '5': k = K_PGUP; break;
                case '6': k = K_PGDN; break;
                }
                i += 2;
                while (i + 1 < n && b[i] != '~' && !(b[i] >= 'A' && b[i] <= 'Z')) i++; // rest of a longer sequence
            } else {
                k = K_ESC;
            }
        } else if (c == 3) k = K_CTRLC;
        else if (c == '\r' || c == '\n') k = K_ENTER;
        else if (c == 0x7f || c == 8) k = K_BACKSPACE;
        else if (c >= 32 && c < 127) { k = K_RUNE; r = c; }
        if (k != K_NONE) { keys[m] = k; runes[m] = r; m++; }
    }
    return m;
}

// Word-wraps s into lines of at most w columns.
static void wrap_lines(lines_t *L, const char *s, int w, int st)
{
    if (w < 20) w = 20;
    const char *p = s;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        int len = (int)strlen(p);
        int cut = len;
        if (len > w) {
            cut = w;
            while (cut > 0 && p[cut] != ' ') cut--;
            if (cut == 0) cut = w;
        }
        sline_t *l = ln_new(L);
        sl_add(l, st, " %.*s", cut, p);
        p += cut;
    }
}

static int log_style(const char *s)
{
    if (strstr(s, "BLOCK FOUND") && strstr(s, "-> accepted")) return S_BGREEN;
    if (strstr(s, "BLOCK FOUND") || strstr(s, "FAILED") || strstr(s, "failed") || strstr(s, "not answering") ||
        strstr(s, "error") || strstr(s, "refus"))
        return S_RED;
    if (strstr(s, "switching node") || strstr(s, "not ready") || strstr(s, "stalled") || strstr(s, "timeout") ||
        strstr(s, "paused"))
        return S_YELLOW;
    if (strstr(s, "is synced") || strstr(s, "answering again") || strstr(s, "using node")) return S_GREEN;
    return S_DIM;
}

static void tui_footer(lines_t *F, tui_t *t, const char *keys)
{
    sline_t *l = ln_new(F);
    if (t->msg[0] && (t->confirm || time(NULL) - t->msgtime < 8))
        sl_add(l, t->msgbad ? S_BYELLOW : S_GREEN, " %s", t->msg);
    l = ln_new(F);
    sl_add(l, S_REV, " %s ", keys);
    if (t->unsaved) sl_add(l, S_YELLOW, "   (settings changed, not saved)");
}

// Builds the whole screen: h lines of w columns.
static void tui_build(tui_t *t, int w, int h, lines_t *L)
{
    lines_t F = {0};
    sline_t *l;
    if (t->view == V_SETTINGS) {
        l = ln_new(L);
        sl_add(l, S_BYELLOW, " mercabridge %s - settings", MB_VER);
        sl_rule(ln_new(L), w);
        for (int i = 0; i < NSITEMS; i++) {
            const sitem_t *it = &SITEMS[i];
            l = ln_new(L);
            char v[600];
            sitem_get(it, &t->ui, v, sizeof v);
            if (i == t->sel && t->editing) snprintf(v, sizeof v, "[%s_]", t->edit);
            sl_add(l, i == t->sel ? S_BCYAN : S_NONE, "%s%-30s ", i == t->sel ? " > " : "   ", it->label);
            sl_add(l, S_BOLD, "%s", v);
            if (it->restart) sl_add(l, S_DIM, "  (needs restart)");
        }
        const sitem_t *it = &SITEMS[t->sel];
        sl_rule(ln_new(L), w);
        l = ln_new(L);
        sl_add(l, S_BOLD, " %s", it->label);
        wrap_lines(L, it->about, (w - 2) < 100 ? w - 2 : 100, S_CYAN);
        l = ln_new(L);
        sl_add(l, S_BOLD, " How much it matters: ");
        sl_add(l, LEVEL_STYLE[it->level], "%s", it->matters);
        sl_rule(ln_new(L), w);
        l = ln_new(L);
        sl_add(l, S_BOLD, " nodes, in the order they are used");
        node_t nl[MAX_NODES];
        int act = -1;
        int nn = nodes_copy(nl, &act);
        for (int i = 0; i < nn; i++) {
            l = ln_new(L);
            const char *state = "ready (synced)";
            int st = S_GREEN;
            char buf[200];
            if (nl[i].bad_url) { snprintf(buf, sizeof buf, "bad URL: %s", nl[i].err); state = buf; st = S_RED; }
            else if (!nl[i].checked) { state = "checking..."; st = S_DIM; }
            else if (!nl[i].connected) { snprintf(buf, sizeof buf, "down: %s", nl[i].err); state = buf; st = S_RED; }
            else if (!nl[i].synced) { snprintf(buf, sizeof buf, "answering, not synced: %s", nl[i].err); state = buf; st = S_YELLOW; }
            char role[16];
            node_role(i, role, sizeof role);
            sl_add(l, S_NONE, "  %s%d. %-26s %-9s ", i == act ? "* " : "  ", i + 1, nl[i].a.show, role);
            sl_add(l, st, "%s", state);
            if (nl[i].connected && nl[i].blocks >= 0) sl_add(l, S_DIM, "  block %lld, %.0f ms", nl[i].blocks, nl[i].latency_ms);
        }
        l = ln_new(L);
        sl_add(l, S_DIM, "  * = the node in use; checked every %d s", NODE_PROBE_S);
        tui_footer(&F, t, t->editing ? "type the new value   Enter accept   Esc cancel"
                                     : "Up/Down choose   Enter change   W save to the config file   Esc back");
    } else if (t->view == V_LOG) {
        l = ln_new(L);
        sl_add(l, S_BYELLOW, " mercabridge %s - log", MB_VER);
        sl_rule(ln_new(L), w);
        int room = h - 4;
        if (room < 1) room = 1;
        char **ll = (char **)calloc((size_t)room, sizeof(char *));
        int n = ll ? logring_tail(ll, room, t->scroll) : 0;
        for (int i = 0; i < n; i++) {
            l = ln_new(L);
            sl_add(l, log_style(ll[i]) == S_DIM ? S_NONE : log_style(ll[i]), " %s", ll[i]);
            free(ll[i]);
        }
        free(ll);
        tui_footer(&F, t, "Up/Down/PgUp/PgDn scroll   Esc back");
    } else {
        snap_t s;
        snap_collect(&s);
        summary_lines(L, &s, 1, w);
        sl_rule(ln_new(L), w);
        int log_room = h >= 30 ? 5 : 2;
        // header, rule, rows..., rule, total, rule, log, footer (2)
        int room = h - L->n - 5 - log_room - 2;
        if (room < 1) room = 1;
        if (t->scroll > s.nrows - 1) t->scroll = s.nrows > 0 ? s.nrows - 1 : 0;
        table_lines(L, &s, w, t->scroll, room, 1, 1);
        sl_rule(ln_new(L), w);
        char *ll[8];
        int n = logring_tail(ll, log_room, 0);
        for (int i = 0; i < n; i++) {
            l = ln_new(L);
            sl_add(l, log_style(ll[i]), " %s", ll[i]);
            free(ll[i]);
        }
        snap_free(&s);
        tui_footer(&F, t, "S settings   L log   Up/Down scroll   Q quit");
    }
    // pad the body so the footer sits on the last two lines
    int body = h - F.n;
    if (L->n > body) L->n = body;
    while (L->n < body) ln_new(L);
    for (int i = 0; i < F.n; i++) *ln_new(L) = F.v[i];
    ln_free(&F);
}

// ---------------------------------------------------------------- text interface: terminal

static struct termios g_tio_old;
static atomic_int g_tio_saved = 0;
static pthread_t g_tui_thr;
static int g_tui_started = 0;

static void tui_restore(void)
{
    if (!atomic_exchange(&g_tio_saved, 0)) return;
    const char *s = "\x1b[0m\x1b[?25h\x1b[?1049l";
    if (write(1, s, strlen(s)) < 0) { /* terminal gone */ }
    tcsetattr(0, TCSAFLUSH, &g_tio_old);
}

static void write_all(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t k = write(fd, p, n);
        if (k < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) { usleep(1000); continue; }
            return;
        }
        p += k;
        n -= (size_t)k;
    }
}

static void tui_draw(tui_t *t)
{
    struct winsize ws;
    int w = 120, h = 30;
    if (ioctl(1, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) { w = ws.ws_col; h = ws.ws_row; }
    if (w < 40) w = 40;
    if (w > SL_MAX) w = SL_MAX;
    if (h < 12) h = 12;
    int color = t->ui.color == 1 || (t->ui.color == 2 && !(getenv("NO_COLOR") && getenv("NO_COLOR")[0]));
    lines_t L = {0};
    tui_build(t, w, h, &L);
    size_t cap = (size_t)L.n * ((size_t)w * 12 + 4) + 16;
    char *out = (char *)malloc(cap);
    if (out) {
        size_t o = (size_t)snprintf(out, cap, "\x1b[H");
        for (int i = 0; i < L.n; i++) {
            if (i) { out[o++] = '\r'; out[o++] = '\n'; }
            o += sl_emit(&L.v[i], w, color, out + o, cap - o);
        }
        write_all(1, out, o);
        free(out);
    }
    ln_free(&L);
}

static void *tui_thread(void *arg)
{
    tui_t *t = (tui_t *)arg;
    tui_draw(t);
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        struct pollfd p = { 0, POLLIN, 0 };
        int r = poll(&p, 1, 500);
        if (r > 0 && (p.revents & POLLIN)) {
            unsigned char buf[64];
            ssize_t n = read(0, buf, sizeof buf);
            if (n <= 0) break; // the terminal is gone: keep mining, stop drawing
            int keys[64], runes[64];
            int m = tui_parse_keys(buf, (int)n, keys, runes, 64);
            for (int i = 0; i < m; i++)
                if (tui_key(t, keys[i], runes[i])) {
                    logf_("stopped from the text interface");
                    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
                }
        } else if (r > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL))) {
            break;
        }
        if (!atomic_load_explicit(&g_stop, memory_order_relaxed)) tui_draw(t);
    }
    return NULL;
}

// Takes over the terminal (raw keys, alternate screen) and starts the interface thread. Returns 0 when running.
static int tui_start(void)
{
    if (tcgetattr(0, &g_tio_old) != 0) return -1;
    struct termios raw = g_tio_old;
    raw.c_iflag &= ~(tcflag_t)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= ~(tcflag_t)(OPOST);
    raw.c_cflag |= CS8;
    raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON | IEXTEN | ISIG);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSAFLUSH, &raw) != 0) return -1;
    atomic_store(&g_tio_saved, 1);
    atexit(tui_restore);
    const char *s = "\x1b[?1049h\x1b[?25l\x1b[2J";
    write_all(1, s, strlen(s));
    static tui_t t;
    memset(&t, 0, sizeof t);
    t.ui = cfg;
    atomic_store_explicit(&g_tui_on, 1, memory_order_relaxed);
    if (pthread_create(&g_tui_thr, NULL, tui_thread, &t) != 0) {
        atomic_store_explicit(&g_tui_on, 0, memory_order_relaxed);
        tui_restore();
        return -1;
    }
    g_tui_started = 1;
    return 0;
}

static void tui_stop(void)
{
    if (g_tui_started) {
        pthread_join(g_tui_thr, NULL);
        g_tui_started = 0;
    }
    tui_restore();
    atomic_store_explicit(&g_tui_on, 0, memory_order_relaxed);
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
        "  --backup-nodes LIST    backup node URLs, comma-separated, used in order when the\n"
        "                         main node is down or not synced ($MCA_BACKUP_NODES)\n"
        "  --solo 0|1             miners get the network difficulty: blocks only (default 0)\n"
        "  --tui 0|1              full-screen text interface in a terminal (default 1)\n"
        "  --poll-timeout S       long-poll client timeout seconds (default 70)\n"
        "  --version              print version and exit\n",
        MB_VER);
}

static atomic_int g_stop_sig = 0; // the signal that asked the bridge to stop, for the log

static void on_signal(int sig)
{
    atomic_store_explicit(&g_stop_sig, sig, memory_order_relaxed);
    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
}

int main(int argc, char **argv)
{
    char cfgfile[512] = {0};
    char cli_listen[128] = {0};
    char cli_addr[256] = {0};
    char cli_cookie[512] = {0};
    char cli_log[512] = {0};
    char cli_backups[2048] = {0};
    int cli_prom = -1;
    int cli_en2sz = 0;
    int cli_vardiff = -1;
    int cli_solo = -1;
    int cli_tui = -1;
    int cli_poll = 0;
    double cli_initdiff = -1;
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
        else if (!strcmp(a, "--var-diff"))   cli_vardiff = i + 1 < argc ? parse_bool(argv[++i]) : 0;
        else if (!strcmp(a, "--solo"))       cli_solo = i + 1 < argc ? parse_bool(argv[++i]) : 0;
        else if (!strcmp(a, "--tui"))        cli_tui = i + 1 < argc ? parse_bool(argv[++i]) : 0;
        else if (!strcmp(a, "--backup-nodes")) snprintf(cli_backups, sizeof cli_backups, "%s", i + 1 < argc ? argv[++i] : "");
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
    if (cfgfile[0]) {
        snprintf(g_cfgpath, sizeof g_cfgpath, "%s", cfgfile);
    } else { // config.yaml beside the binary, if present (it is also where W in the settings writes one)
        char exe[1024];
        ssize_t el = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (el > 0) {
            exe[el] = 0;
            char *sl = strrchr(exe, '/');
            if (sl) {
                *sl = 0;
                snprintf(g_cfgpath, sizeof g_cfgpath, "%.490s/config.yaml", exe);
                struct stat st;
                if (stat(g_cfgpath, &st) == 0) snprintf(cfgfile, sizeof cfgfile, "%s", g_cfgpath);
            }
        }
    }
    if (cfgfile[0]) {
        struct stat cst;
        if (stat(cfgfile, &cst) != 0 && errno == ENOENT) // named but not written yet: W in the settings creates it
            logf_("config file %s does not exist yet: using the defaults (W in the settings writes it)", cfgfile);
        else if (cfg_parse_file(cfgfile) < 0) return 1;
    }
    cfg_apply_env();
    if (cli_listen[0])  { snprintf(cfg.listen, sizeof cfg.listen, "%s", cli_listen); note_override("listen"); }
    if (cli_addr[0]) {
        snprintf(cfg.payout_address, sizeof cfg.payout_address, "%s", cli_addr);
        g_secret_in_file[SEC_PAYOUT] = 0;
        note_override("payout_address");
        fprintf(stderr, "warning: --address is visible in ps output; "
                        "prefer the config file or $MCA_PAYOUT_ADDRESS\n");
    }
    if (cli_cookie[0])  {
        snprintf(cfg.rpc_cookie, sizeof cfg.rpc_cookie, "%s", cli_cookie);
        g_secret_in_file[SEC_COOKIE] = 0;
        note_override("rpc_cookie");
    }
    if (cli_prom >= 0)   { cfg.prom_port = cli_prom; note_override("prom_port"); }
    if (cli_en2sz)       { cfg.en2sz = cli_en2sz; note_override("extranonce_size"); }
    if (cli_vardiff >= 0) { cfg.var_diff = cli_vardiff; note_override("var_diff"); }
    if (cli_solo >= 0)   { cfg.solo_mining = cli_solo; note_override("solo_mining"); }
    if (cli_tui >= 0)    cfg.tui = cli_tui;
    if (cli_poll)        { cfg.poll_timeout = cli_poll; note_override("poll_timeout"); }
    if (cli_initdiff >= 0) { cfg.init_share_diff = cli_initdiff; note_override("init_share_diff"); }
    if (cli_devfee >= 0) { cfg.dev_fee = cli_devfee; note_override("dev_fee"); }
    if (cli_backups[0])  { cfg_set_backups(cli_backups); note_override("backup_nodes"); }
    // environment values for logins were noted by cfg_set_kv; they are not written back to the file
    for (int i = 0; i < g_noverride; i++) {
        if (!strcmp(g_override[i], "rpc_user")) g_secret_in_file[SEC_USER] = 0;
        if (!strcmp(g_override[i], "rpc_pass")) g_secret_in_file[SEC_PASS] = 0;
        if (!strcmp(g_override[i], "rpc_cookie") || !strcmp(g_override[i], "rpc_cookie_file")) g_secret_in_file[SEC_COOKIE] = 0;
        if (!strcmp(g_override[i], "payout_address")) g_secret_in_file[SEC_PAYOUT] = 0;
        if (!strcmp(g_override[i], "rpc_url")) g_secret_in_file[SEC_URL] = 0;
    }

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
    // A closed terminal or a screen/tmux session that is ended sends SIGHUP: stop cleanly and say so in the log
    // (unhandled, it ended the bridge without a line anywhere).
    signal(SIGHUP, on_signal);
    signal(SIGQUIT, on_signal);
    signal(SIGPIPE, SIG_IGN);

    // Nodes: the main node and the backups, each checked every NODE_PROBE_S s by its own thread. Wait for the
    // first checks (up to 25 s: a node that does not answer takes up to 15 s) so the bridge starts on a synced
    // node when there is one.
    {
        nodeaddr_t a;
        char e[120];
        if (node_parse_url(cfg.rpc_url, &a, e, sizeof e) < 0) {
            logf_("rpc_url: %s", e);
            return 2;
        }
        nodes_set(cfg.rpc_url, cfg.backup_nodes, cfg.nbackup);
        for (intptr_t i = 0; i < MAX_NODES; i++) {
            pthread_t nt;
            if (pthread_create(&nt, NULL, node_probe_thread, (void *)i) == 0) pthread_detach(nt);
        }
        if (cfg.nbackup) logf_("backup nodes: %d, used in order when the main node is down or not synced", cfg.nbackup);
        for (int t = 0; t < 250 && !atomic_load_explicit(&g_stop, memory_order_relaxed); t++) {
            node_t nl[MAX_NODES];
            int act = -1, all = 1;
            int nn = nodes_copy(nl, &act);
            for (int i = 0; i < nn; i++)
                if (!nl[i].checked && !nl[i].bad_url) all = 0;
            if (act >= 0 && (nl[act].synced || all)) break;
            usleep(100000);
        }
        if (node_active(NULL, NULL) < 0) {
            logf_("no node is answering (%s%s); will retry after a restart", a.show, cfg.nbackup ? " and the backups" : "");
            return 2;
        }
    }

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

    // Initial share difficulty: fixed value, or (0 = auto) ~1 share per 60/shares_per_min s at the network rate.
    {
        double rate = 0;
        if (fetch_network_rate(&rate) == 0 && rate > 0.0) {
            pthread_mutex_lock(&g_statl);
            g_net_rate = rate;
            pthread_mutex_unlock(&g_statl);
        }
        g_init_diff = init_diff_effective();
        if (cfg.init_share_diff > 0) logf_("init share diff %.3e (fixed)", g_init_diff);
        else if (rate > 0) logf_("network rate %.0f H/s -> init share diff %.3e (~%g shares/min)", rate, g_init_diff, cfg.shares_per_min);
        else logf_("network rate unavailable; init share diff %.3e", g_init_diff);
    }
    atomic_store_explicit(&g_solo, cfg.solo_mining ? 1 : 0, memory_order_relaxed);
    if (cfg.solo_mining) logf_("solo difficulty: rigs get the network difficulty and report blocks only");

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

    // The text interface, when started in a terminal (under systemd or a pipe: the plain stats table).
    if (cfg.tui && isatty(0) && isatty(1)) {
        if (tui_start() == 0) logf_("text interface on (S settings, L log, Q quit)");
        else logf_("could not take over the terminal; printing the stats table instead");
    }

    event_loop(lfd, pfd);

    tui_stop();
    int ssig = atomic_load_explicit(&g_stop_sig, memory_order_relaxed);
    if (ssig == SIGHUP) logf_("stopped: the terminal or screen session it ran in was closed (SIGHUP)");
    else if (ssig) logf_("stopped by signal %d (%s)", ssig, ssig == SIGTERM ? "SIGTERM, a service stop" : ssig == SIGINT ? "SIGINT, Ctrl-C" : ssig == SIGQUIT ? "SIGQUIT" : "other");
    logf_("shutting down");
    // Close all worker connections.
    pthread_mutex_lock(&g_conl_lock);
    conn_t *c = g_conl;
    while (c) {
        conn_t *nx = c->next;
        conn_close_fd(c);
        conn_unlink(c);
        c = nx;
    }
    pthread_mutex_unlock(&g_conl_lock);
    close(lfd);
    if (pfd >= 0) close(pfd);
    return 0;
}
