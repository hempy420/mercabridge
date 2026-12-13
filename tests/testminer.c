// testminer: CPU-only MCA-STRATUM miner for e2e, dialect and stale tests.
// Mines with mercahash2.c (the reference hash), speaks the bridge dialect.
// usage: testminer HOST PORT USER NTHREADS SECS [opts]
//   --resubmit     resubmit the first accepted share once (expect dup or stale)
//   --kobold       send mining.set_difficulty [attempts] after subscribe
//   --suggest      send mining.suggest_difficulty [DIFF] after authorize
//   --dpw DIFF     authorize with password "d=DIFF"
//   --nosubparams  subscribe with [] instead of [agent, proto]
//   --mercaminer   subscribe as mercaminer/test and read merkle_branch group-swapped (legacy form)
// Prints one JSON summary line on exit.
// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../src/mercahash2.h"
#include "../src/sha256.h"
#include "../src/u256.h"
#include "../src/json_mini.h"

#define MAXBR 128
#define EN1_BYTES 4

typedef struct {
    int have;
    char id[17];
    uint8_t prev[32];
    uint8_t cb1[256]; int cb1l;
    uint8_t cb2[512]; int cb2l;
    uint8_t branch[MAXBR][32]; int depth;
    uint32_t version, nbits, curtime;
} job_t;

static int g_fd = -1;
static atomic_int g_stop;
static atomic_ullong g_nonce;
static atomic_ullong g_hashes;
static atomic_ullong g_submitted, g_accepted, g_invalid, g_dup, g_stale, g_err;
static atomic_int g_resub;

static job_t g_job;
static uint8_t g_en1[4];
static int g_en2sz = 4;
static double g_diff = 1.0;
static uint8_t g_tgt[32];
static pthread_mutex_t g_jlock = PTHREAD_MUTEX_INITIALIZER;

static char g_host[128];
static int g_port;
static char g_user[128];
static int g_secs;
static int g_do_resubnow; // --resubmit-now: send the first share again at once (same job: expect dup)
static int g_do_resubmit, g_do_kobold, g_do_suggest, g_do_nosub, g_do_merca;
static double g_wdiff = 1e6;
static int g_nextid = 2;

static int hex2bin_l(const char *hex, uint8_t *out, int n)
{
    if ((int)strlen(hex) != 2 * n) return -1;
    for (int i = 0; i < n; i++) {
        int hi = hex[i * 2], lo = hex[i * 2 + 1];
        int a = isdigit((unsigned char)hi) ? hi - '0' : tolower((unsigned char)hi) - 'a' + 10;
        int b = isdigit((unsigned char)lo) ? lo - '0' : tolower((unsigned char)lo) - 'a' + 10;
        if (a < 0 || a > 15 || b < 0 || b > 15) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}
static void bin2hex_l(const uint8_t *in, int n, char *out)
{
    static const char *d = "0123456789abcdef";
    for (int i = 0; i < n; i++) { out[i * 2] = d[in[i] >> 4]; out[i * 2 + 1] = d[in[i] & 15]; }
    out[2 * n] = 0;
}
static void group_swap(uint8_t h[32])
{
    for (int g = 0; g < 8; g++) {
        uint8_t *p = h + 4 * g;
        uint8_t t = p[0]; p[0] = p[3]; p[3] = t;
        t = p[1]; p[1] = p[2]; p[2] = t;
    }
}
static int disp_to_storage(const char *hex, uint8_t out[32])
{
    if (hex2bin_l(hex, out, 32)) return -1;
    group_swap(out);
    return 0;
}
static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void set_target(double d)
{
    u256 t;
    u256_share_target(d, &t);
    u256_to_le_bytes(&t, g_tgt);
}
static pthread_mutex_t g_wlock = PTHREAD_MUTEX_INITIALIZER;
static int send_line(const char *line)
{
    pthread_mutex_lock(&g_wlock);
    size_t n = strlen(line);
    const char *p = line;
    while (n) {
        ssize_t w = send(g_fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) { pthread_mutex_unlock(&g_wlock); return -1; }
        p += w; n -= (size_t)w;
    }
    pthread_mutex_unlock(&g_wlock);
    return 0;
}

static void handle_notify(jnode *p)
{
    if (!p || p->t != JN_ARR || p->n < 8) return;
    jnode *a0 = jn_at(p, 0), *a1 = jn_at(p, 1), *a2 = jn_at(p, 2), *a3 = jn_at(p, 3);
    jnode *a4 = jn_at(p, 4), *a5 = jn_at(p, 5), *a6 = jn_at(p, 6), *a7 = jn_at(p, 7);
    if (!a0 || a0->t != JN_STR || !a1 || a1->t != JN_STR || !a2 || a2->t != JN_STR ||
        !a3 || a3->t != JN_STR || !a4 || a4->t != JN_ARR || !a5 || a5->t != JN_STR ||
        !a6 || a6->t != JN_STR || !a7 || a7->t != JN_STR) return;
    job_t nj;
    memset(&nj, 0, sizeof nj);
    snprintf(nj.id, sizeof nj.id, "%s", a0->s);
    if (disp_to_storage(a1->s, nj.prev)) return;
    nj.cb1l = (int)strlen(a2->s) / 2;
    if ((int)strlen(a2->s) % 2 || nj.cb1l > (int)sizeof nj.cb1 ||
        hex2bin_l(a2->s, nj.cb1, nj.cb1l)) return;
    nj.cb2l = (int)strlen(a3->s) / 2;
    if ((int)strlen(a3->s) % 2 || nj.cb2l > (int)sizeof nj.cb2 ||
        hex2bin_l(a3->s, nj.cb2, nj.cb2l)) return;
    nj.depth = a4->n > MAXBR ? MAXBR : a4->n;
    for (int b = 0; b < nj.depth; b++) {
        jnode *bb = jn_at(a4, b);
        if (!bb || bb->t != JN_STR ||
            (g_do_merca ? disp_to_storage(bb->s, nj.branch[b]) : hex2bin_l(bb->s, nj.branch[b], 32))) return;
    }
    nj.version = (uint32_t)strtoul(a5->s, NULL, 16);
    nj.nbits = (uint32_t)strtoul(a6->s, NULL, 16);
    nj.curtime = (uint32_t)strtoul(a7->s, NULL, 16);
    nj.have = 1;
    pthread_mutex_lock(&g_jlock);
    g_job = nj;
    pthread_mutex_unlock(&g_jlock);
}

static char rbuf[1 << 20];
static size_t rlen = 0, rused = 0;
static int g_ready;
static int g_seen = -1;
static int g_do_suggest_dpw; // --dpw: authorize with password "d=D"

static int read_more(void)
{
    if (rused + 4096 > sizeof rbuf) return -1;
    ssize_t n = recv(g_fd, rbuf + rused, sizeof rbuf - rused, 0);
    if (n <= 0) return -1;
    rused += (size_t)n;
    return 0;
}
static char *next_line(void)
{
    for (;;) {
        for (size_t i = rlen; i < rused; i++) {
            if (rbuf[i] == '\n') {
                rbuf[i] = 0;
                char *line = rbuf + rlen;
                rlen = i + 1;
                if (rlen > 65536) {
                    memmove(rbuf, rbuf + rlen, rused - rlen);
                    rused -= rlen;
                    rlen = 0;
                }
                return line;
            }
        }
        if (read_more() < 0) return NULL;
    }
}

static void process_line(char *line)
{
    line[strcspn(line, "\r\n")] = 0;
    jnode root;
    if (jn_parse(line, &root)) return;
    jnode *idn = jn_get(&root, "id");
    jnode *mn = jn_get(&root, "method");
    if (mn && mn->t == JN_STR) {
        if (!strcmp(mn->s, "mining.notify")) {
            handle_notify(jn_get(&root, "params"));
        } else if (!strcmp(mn->s, "mining.set_difficulty")) {
            jnode *p = jn_get(&root, "params");
            jnode *v = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
            if (v && v->t == JN_NUM && v->s) {
                double d = strtod(v->s, NULL);
                if (d > 0) {
                    pthread_mutex_lock(&g_jlock);
                    g_diff = d;
                    set_target(d);
                    pthread_mutex_unlock(&g_jlock);
                }
            }
        }
    } else if (idn && idn->t == JN_NUM && idn->s) {
        int myid = atoi(idn->s);
        g_seen = myid;
        if (myid == 0) {
            // Subscribe reply: result = [ [subscriptions], "<en1hex>", <en2sz> ].
            jnode *res = jn_get(&root, "result");
            if (res && res->t == JN_ARR) {
                jnode *e1 = jn_at(res, 1);
                jnode *e2 = jn_at(res, 2);
                if (e1 && e1->t == JN_STR && e1->s)
                    hex2bin_l(e1->s, g_en1, EN1_BYTES);
                if (e2 && e2->t == JN_NUM && e2->s) {
                    int sz = atoi(e2->s);
                    if (sz >= 1 && sz <= 8) g_en2sz = sz;
                }
            }
        } else if (myid >= 2) {
            jnode *res = jn_get(&root, "result");
            jnode *err = jn_get(&root, "error");
            if (res && res->t == JN_BOOL && res->b)
                atomic_fetch_add_explicit(&g_accepted, 1, memory_order_relaxed);
            else if (err && err->t == JN_OBJ) {
                jnode *code = jn_get(err, "code");
                int c = code && code->t == JN_NUM && code->s ? atoi(code->s) : 0;
                if (c == 22) atomic_fetch_add_explicit(&g_dup, 1, memory_order_relaxed);
                else if (c == 21) atomic_fetch_add_explicit(&g_stale, 1, memory_order_relaxed);
                else if (c == 23) atomic_fetch_add_explicit(&g_invalid, 1, memory_order_relaxed);
                else atomic_fetch_add_explicit(&g_err, 1, memory_order_relaxed);
            } else
                atomic_fetch_add_explicit(&g_err, 1, memory_order_relaxed);
        }
    }
    jn_free_root(&root);
}

static int wait_id(int id)
{
    g_seen = -1;
    for (;;) {
        char *line = next_line();
        if (!line) return -1;
        process_line(line);
        if (g_seen == id) return 0;
    }
}

static void *reader_thread(void *arg)
{
    (void)arg;
    char line[512];
    // 1. subscribe
    snprintf(line, sizeof line, g_do_nosub ?
             "{\"id\":0,\"method\":\"mining.subscribe\",\"params\":[]}\n" :
             g_do_merca ?
             "{\"id\":0,\"method\":\"mining.subscribe\",\"params\":[\"mercaminer/test\",\"2\"]}\n" :
             "{\"id\":0,\"method\":\"mining.subscribe\",\"params\":[\"testminer/0.2\",\"2\"]}\n");
    if (send_line(line) < 0) return NULL;
    wait_id(0);
    // 2. authorize
    char pw[64];
    if (g_do_suggest_dpw) snprintf(pw, sizeof pw, "d=%g", g_wdiff);
    else snprintf(pw, sizeof pw, "x");
    snprintf(line, sizeof line,
             "{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"%s\",\"%s\"]}\n",
             g_user, pw);
    if (send_line(line) < 0) return NULL;
    wait_id(1);
    // 3. optional dialect extras
    int nid = 2;
    if (g_do_kobold) {
        double attempts = g_wdiff * 4294967296.0;
        snprintf(line, sizeof line,
                 "{\"id\":%d,\"method\":\"mining.set_difficulty\",\"params\":[%.0f]}\n",
                 nid++, attempts);
        send_line(line);
        wait_id(nid - 1);
    }
    if (g_do_suggest) {
        snprintf(line, sizeof line,
                 "{\"id\":%d,\"method\":\"mining.suggest_difficulty\",\"params\":[%g]}\n",
                 nid++, g_wdiff);
        send_line(line);
        wait_id(nid - 1);
    }
    g_ready = 1;
    for (;;) {
        if (g_stop) break;
        char *l = next_line();
        if (!l) break;
        process_line(l);
    }
    return NULL;
}

static void *miner_thread(void *arg)
{
    int tid = (int)(intptr_t)arg;
    uint8_t *pad = (uint8_t *)malloc(MERCA2_SCRATCHPAD_BYTES);
    if (!pad) return NULL;
    uint8_t en2[8];
    char en2hex[17];
    for (int i = 0; i < 8; i++) en2[i] = (uint8_t)(0xA0 + tid * 8 + i);
    bin2hex_l(en2, g_en2sz, en2hex);

    uint8_t txid[32], merkle[32], hdr[80], dg[32];
    uint8_t cb[256 + 8 + 512];
    for (;;) {
        if (g_stop) break;
        uint32_t ntime = (uint32_t)time(NULL);
        uint32_t nonce = (uint32_t)atomic_fetch_add_explicit(&g_nonce, 1, memory_order_relaxed);
        pthread_mutex_lock(&g_jlock);
        if (!g_job.have) {
            pthread_mutex_unlock(&g_jlock);
            usleep(2000);
            continue;
        }
        job_t j = g_job;
        uint8_t e1[4];
        memcpy(e1, g_en1, 4);
        int e2sz = g_en2sz;
        pthread_mutex_unlock(&g_jlock);

        size_t off = 0;
        memcpy(cb + off, j.cb1, (size_t)j.cb1l); off += (size_t)j.cb1l;
        memcpy(cb + off, e1, 4); off += 4;
        memcpy(cb + off, en2, (size_t)e2sz); off += (size_t)e2sz;
        memcpy(cb + off, j.cb2, (size_t)j.cb2l); off += (size_t)j.cb2l;
        sha256d(cb, off, txid);
        memcpy(merkle, txid, 32);
        for (int b = 0; b < j.depth; b++) {
            uint8_t tmp[64];
            memcpy(tmp, merkle, 32);
            memcpy(tmp + 32, j.branch[b], 32);
            sha256d(tmp, 64, merkle);
        }
        put_le32(hdr, j.version);
        memcpy(hdr + 4, j.prev, 32);
        memcpy(hdr + 36, merkle, 32);
        put_le32(hdr + 68, ntime);
        put_le32(hdr + 72, j.nbits);
        put_le32(hdr + 76, nonce);
        mercahash2_hash(hdr, pad, dg);
        atomic_fetch_add_explicit(&g_hashes, 1, memory_order_relaxed);
        pthread_mutex_lock(&g_jlock);
        int hit = u256_leq_bytes(dg, g_tgt);
        pthread_mutex_unlock(&g_jlock);
        if (!hit) continue;

        char line[512];
        snprintf(line, sizeof line,
                 "{\"id\":%d,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\",\"%08x\",\"%08x\"]}\n",
                 __sync_fetch_and_add((int *)&g_nextid, 1), g_user, j.id, en2hex, ntime, nonce);
        if (send_line(line) < 0) break;
        atomic_fetch_add_explicit(&g_submitted, 1, memory_order_relaxed);
        if (g_do_resubmit && !atomic_exchange_explicit(&g_resub, 1, memory_order_relaxed)) {
            // Give the bridge time to rotate to the new job (the block was just
            // accepted), so the identical resubmission lands as stale.
            for (int i = 0; i < 40 && !g_stop && !g_do_resubnow; i++) usleep(100000);
            snprintf(line, sizeof line,
                     "{\"id\":%d,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\",\"%08x\",\"%08x\"]}\n",
                     __sync_fetch_and_add((int *)&g_nextid, 1), g_user, j.id, en2hex, ntime, nonce);
            if (send_line(line) < 0) break;
            atomic_fetch_add_explicit(&g_submitted, 1, memory_order_relaxed);
        }
    }
    free(pad);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s HOST PORT USER NTHREADS SECS [--resubmit] [--resubmit-now] [--kobold] [--suggest] [--dpw] [--nosubparams] [--mercaminer] [--diff D]\n",
                argv[0]);
        return 2;
    }
    snprintf(g_host, sizeof g_host, "%s", argv[1]);
    g_port = atoi(argv[2]);
    snprintf(g_user, sizeof g_user, "%s", argv[3]);
    int nthr = atoi(argv[4]);
    g_secs = atoi(argv[5]);
    for (int i = 6; i < argc; i++) {
        if (!strcmp(argv[i], "--resubmit")) g_do_resubmit = 1;
        else if (!strcmp(argv[i], "--resubmit-now")) g_do_resubmit = g_do_resubnow = 1;
        else if (!strcmp(argv[i], "--kobold")) g_do_kobold = 1;
        else if (!strcmp(argv[i], "--suggest")) g_do_suggest = 1;
        else if (!strcmp(argv[i], "--dpw")) g_do_suggest_dpw = 1;
        else if (!strcmp(argv[i], "--nosubparams")) g_do_nosub = 1;
        else if (!strcmp(argv[i], "--mercaminer")) g_do_merca = 1;
        else if (!strcmp(argv[i], "--diff") && i + 1 < argc) g_wdiff = atof(argv[++i]);
        else { fprintf(stderr, "unknown opt %s\n", argv[i]); return 2; }
    }

    g_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_port);
    if (inet_pton(AF_INET, g_host, &sa.sin_addr) != 1) {
        fprintf(stderr, "bad host\n");
        return 1;
    }
    if (connect(g_fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        perror("connect");
        return 1;
    }
    set_target(g_diff);

    pthread_t rt;
    pthread_create(&rt, NULL, reader_thread, NULL);
    for (int i = 0; i < 500 && !g_ready; i++) usleep(20000);
    if (!g_ready) {
        fprintf(stderr, "handshake failed\n");
        return 1;
    }
    pthread_t mt[64];
    if (nthr > 64) nthr = 64;
    for (int i = 0; i < nthr; i++)
        pthread_create(&mt[i], NULL, miner_thread, (void *)(intptr_t)i);
    for (int i = 0; i < g_secs * 10; i++) {
        usleep(100000);
        if (g_stop) break;
    }
    g_stop = 1;
    for (int i = 0; i < nthr; i++) pthread_join(mt[i], NULL);
    pthread_join(rt, NULL);
    close(g_fd);

    printf("{\"user\":\"%s\",\"submitted\":%llu,\"accepted\":%llu,\"invalid\":%llu,"
           "\"dup\":%llu,\"stale\":%llu,\"err\":%llu,\"hashes\":%llu}\n",
           g_user,
           (unsigned long long)atomic_load(&g_submitted),
           (unsigned long long)atomic_load(&g_accepted),
           (unsigned long long)atomic_load(&g_invalid),
           (unsigned long long)atomic_load(&g_dup),
           (unsigned long long)atomic_load(&g_stale),
           (unsigned long long)atomic_load(&g_err),
           (unsigned long long)atomic_load(&g_hashes));
    return 0;
}
