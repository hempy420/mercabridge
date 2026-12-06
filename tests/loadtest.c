// loadtest: N fake stratum workers, each submitting 1 share/s for SECS seconds.
//
// Pure TCP + JSON client: no hashing. Each worker subscribes, authorizes, then
// paces one mining.submit per second with a random en2/nonce built on the last
// job it saw. The bridge does all the work (queue, verify, de-dup, vardiff).
// Meant to run against an ASan bridge; the run passes when the bridge stays up,
// the client loses no connections, and ASan/LSan report nothing.
//
// usage: loadtest HOST PORT USER NWORKERS SECS
// exit:  0 = no lost connections, 1 = some worker lost its connection
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include "../src/json_mini.h"

#define MAXEN2 16

static const char *g_host;
static int g_port, g_secs;
static const char *g_user;
static atomic_int g_next = 0;

static atomic_llong c_submitted = 0, c_accepted = 0, c_invalid = 0,
    c_dup = 0, c_stale = 0, c_queuefull = 0, c_other = 0, c_lost = 0;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int send_line(int fd, const char *s)
{
    size_t n = strlen(s);
    while (n) {
        ssize_t w = send(fd, s, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        s += w;
        n -= (size_t)w;
    }
    return 0;
}

// Blocking line reader with a timeout; returns 1 on a full line, 0 on timeout,
// -1 on closed/error.
static int read_line(int fd, char *buf, size_t cap, int timeout_ms)
{
    size_t n = 0;
    for (;;) {
        char c;
        fd_set rf;
        struct timeval tv;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int r = select(fd + 1, &rf, NULL, NULL, &tv);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return 0;
        ssize_t k = recv(fd, &c, 1, 0);
        if (k <= 0) return -1;
        if (c == '\n') {
            buf[n] = 0;
            return 1;
        }
        if (n + 1 < cap) buf[n++] = c;
    }
}

static void hexen2(int en2sz, char out[2 * MAXEN2 + 1])
{
    for (int i = 0; i < en2sz; i++)
        out[2 * i] = "0123456789abcdef"[rand() & 15],
        out[2 * i + 1] = "0123456789abcdef"[rand() & 15];
    out[2 * en2sz] = 0;
}

static void *worker(void *arg)
{
    long id = (long)arg;
    srand((unsigned)(id * 2654435761u ^ (unsigned)time(NULL)));

    int fd = -1;
    for (int t = 0; t < 30 && fd < 0; t++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) break;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)g_port);
        sa.sin_addr.s_addr = inet_addr(g_host);
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
            close(fd);
            fd = -1;
            usleep(200000);
        }
    }
    if (fd < 0) {
        atomic_fetch_add(&c_lost, 1);
        return NULL;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    struct timeval rt = { 60, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);

    char line[4096];
    // 1. subscribe
    if (send_line(fd, "{\"id\":0,\"method\":\"mining.subscribe\",\"params\":[\"loadtest/0.1\",\"2\"]}\n") < 0)
        goto lost;
    // 2. authorize
    snprintf(line, sizeof line,
             "{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"%s\",\"x\"]}\n", g_user);
    if (send_line(fd, line) < 0) goto lost;

    int en2sz = 4, got_sub = 0, got_auth = 0;
    char jobid[17] = {0};
    int have_job = 0;
    uint32_t ntime = 0;
    int64_t start = now_ms();
    int64_t deadline = start + (int64_t)g_secs * 1000;

    for (;;) {
        if (now_ms() >= deadline) break;
        if (!got_sub || !got_auth) {
            int r = read_line(fd, line, sizeof line, 30000);
            if (r <= 0) goto lost;
            jnode root;
            if (jn_parse(line, &root) < 0) { jn_free_root(&root); continue; }
            if (!strcmp(jn_get(&root, "method") ? jn_get(&root, "method")->s : "", "mining.subscribe") ||
                (jn_get(&root, "id") && jn_get(&root, "id")->s && !strcmp(jn_get(&root, "id")->s, "0"))) {
                jnode *res = jn_get(&root, "result");
                jnode *e2 = res ? jn_at(res, 2) : NULL;
                if (e2 && e2->t == JN_NUM && e2->s) {
                    int sz = atoi(e2->s);
                    if (sz >= 1 && sz <= MAXEN2) en2sz = sz;
                }
                got_sub = 1;
            } else if (jn_get(&root, "id") && jn_get(&root, "id")->s &&
                       !strcmp(jn_get(&root, "id")->s, "1")) {
                got_auth = 1;
            }
            jn_free_root(&root);
            continue;
        }

        // Pace to 1 share/s: sleep until the next whole second since start
        // (clamped at the deadline so the final second does not free-run).
        {
            int64_t t = now_ms();
            if (t < deadline) {
                int64_t next = start + ((t - start) / 1000 + 1) * 1000;
                if (next > deadline) next = deadline;
                if (next > t)
                    usleep((useconds_t)((next - t) * 1000));
            }
        }
        if (now_ms() >= deadline) break;

        if (!have_job) {
            int r = read_line(fd, line, sizeof line, 30000);
            if (r <= 0) goto lost;
            jnode root;
            if (jn_parse(line, &root) < 0) { jn_free_root(&root); continue; }
            if (!strcmp(jn_get(&root, "method") ? jn_get(&root, "method")->s : "", "mining.notify")) {
                jnode *p = jn_get(&root, "params");
                jnode *jid = p ? jn_at(p, 0) : NULL;
                jnode *ct = p ? jn_at(p, 7) : NULL;
                if (jid && jid->t == JN_STR && jid->s && strlen(jid->s) == 16) {
                    memcpy(jobid, jid->s, 16);
                    jobid[16] = 0;
                    have_job = 1;
                }
                if (ct && ct->t == JN_STR && ct->s)
                    ntime = (uint32_t)strtoul(ct->s, NULL, 16);
            }
            jn_free_root(&root);
            continue;
        }

        char en2h[2 * MAXEN2 + 1];
        hexen2(en2sz, en2h);
        uint32_t nonce = (uint32_t)rand();
        int rid = atomic_fetch_add(&g_next, 1);
        snprintf(line, sizeof line,
                 "{\"id\":%d,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\",\"%08x\",\"%08x\"]}\n",
                 rid, g_user, jobid, en2h, ntime, nonce);
        if (send_line(fd, line) < 0) goto lost;
        atomic_fetch_add(&c_submitted, 1);

        // Wait for this response, processing anything else that arrives.
        int got = 0;
        while (!got) {
            int r = read_line(fd, line, sizeof line, 30000);
            if (r <= 0) goto lost;
            jnode root;
            if (jn_parse(line, &root) < 0) { jn_free_root(&root); continue; }
            jnode *mid = jn_get(&root, "id");
            if (mid && mid->t == JN_NUM && mid->s && atoi(mid->s) == rid) {
                jnode *res = jn_get(&root, "result");
                jnode *err = jn_get(&root, "error");
                if (res && res->t == JN_BOOL && res->b) atomic_fetch_add(&c_accepted, 1);
                else if (err) {
                    jnode *code = jn_get(err, "code");
                    int c = code && code->t == JN_NUM && code->s ? atoi(code->s) : 0;
                    if (c == 22) atomic_fetch_add(&c_dup, 1);
                    else if (c == 21) atomic_fetch_add(&c_stale, 1);
                    else if (c == 23) atomic_fetch_add(&c_invalid, 1);
                    else if (c == 20) atomic_fetch_add(&c_queuefull, 1);
                    else atomic_fetch_add(&c_other, 1);
                } else atomic_fetch_add(&c_other, 1);
                got = 1;
            } else if (!strcmp(jn_get(&root, "method") ? jn_get(&root, "method")->s : "", "mining.notify")) {
                jnode *p = jn_get(&root, "params");
                jnode *jid = p ? jn_at(p, 0) : NULL;
                jnode *ct = p ? jn_at(p, 7) : NULL;
                if (jid && jid->t == JN_STR && jid->s && strlen(jid->s) == 16) {
                    memcpy(jobid, jid->s, 16);
                    jobid[16] = 0;
                    have_job = 1;
                }
                if (ct && ct->t == JN_STR && ct->s)
                    ntime = (uint32_t)strtoul(ct->s, NULL, 16);
            }
            jn_free_root(&root);
        }
    }
    close(fd);
    return NULL;

lost:
    if (fd >= 0) close(fd);
    atomic_fetch_add(&c_lost, 1);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s HOST PORT USER NWORKERS SECS\n", argv[0]);
        return 2;
    }
    g_host = argv[1];
    g_port = atoi(argv[2]);
    g_user = argv[3];
    int n = atoi(argv[4]);
    g_secs = atoi(argv[5]);

    pthread_t *th = (pthread_t *)malloc(sizeof(pthread_t) * (size_t)n);
    int64_t t0 = now_ms();
    for (int i = 0; i < n; i++)
        pthread_create(&th[i], NULL, worker, (void *)(long)i);
    for (int i = 0; i < n; i++)
        pthread_join(th[i], NULL);
    free(th);
    int64_t dt = (now_ms() - t0) / 1000;

    printf("{\"workers\":%d,\"secs\":%d,\"elapsed_s\":%ld,"
           "\"submitted\":%lld,\"accepted\":%lld,\"invalid\":%lld,\"dup\":%lld,"
           "\"stale\":%lld,\"queue_full\":%lld,\"other_err\":%lld,\"lost\":%lld}\n",
           n, g_secs, (long)dt,
           (long long)atomic_load(&c_submitted), (long long)atomic_load(&c_accepted),
           (long long)atomic_load(&c_invalid), (long long)atomic_load(&c_dup),
           (long long)atomic_load(&c_stale), (long long)atomic_load(&c_queuefull),
           (long long)atomic_load(&c_other), (long long)atomic_load(&c_lost));
    return atomic_load(&c_lost) == 0 ? 0 : 1;
}
