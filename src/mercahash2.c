// MercaHash V2 CPU reference. Line-by-line port of mercahash_v2.cpp; no logic changes.
// SPDX-License-Identifier: MIT
#include "mercahash2.h"
#include "sha3.h"
#include <string.h>

static const uint64_t C[8] = {
    0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL, 0x94D049BB133111EBULL, 0xD6E8FEB86659FD93ULL,
    0xA0761D6478BD642FULL, 0xE7037ED1A0B428DBULL, 0x8EBC6AF09C88C6E3ULL, 0x589965CC75374CC3ULL,
};
static const int R1[8] = {13, 29, 43, 57, 17, 31, 47, 59};
static const int R2[8] = {37, 53, 11, 23, 41, 7, 19, 61};
static const int CR[8] = {7, 19, 31, 43, 11, 23, 37, 53};

static const char *DOMAIN_STATE0 = "MercaHash-v2/state/0";    // 20 B
static const char *DOMAIN_STATE1 = "MercaHash-v2/state/1";    // 20 B
static const char *DOMAIN_CHECK = "MercaHash-v2/checkpoint";  // 23 B
static const char *DOMAIN_FINAL = "MercaHash-v2/final";       // 18 B

static inline uint64_t rotl64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }
static inline uint64_t le64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}
static inline void store_le64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32); p[5] = (uint8_t)(v >> 40); p[6] = (uint8_t)(v >> 48); p[7] = (uint8_t)(v >> 56);
}

static void G(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d)
{
    *a += *b;
    *d = rotl64(*d ^ *a, 32);
    *c += *d;
    *b = rotl64(*b ^ *c, 24);
    *a += *b;
    *d = rotl64(*d ^ *a, 16);
    *c += *d;
    *b = rotl64(*b ^ *c, 63);
}

static void arx_columns(uint64_t *s)
{
    G(&s[0], &s[4], &s[8], &s[12]);
    G(&s[1], &s[5], &s[9], &s[13]);
    G(&s[2], &s[6], &s[10], &s[14]);
    G(&s[3], &s[7], &s[11], &s[15]);
}
static void arx_diagonals(uint64_t *s)
{
    G(&s[0], &s[5], &s[10], &s[15]);
    G(&s[1], &s[6], &s[11], &s[12]);
    G(&s[2], &s[7], &s[8], &s[13]);
    G(&s[3], &s[4], &s[9], &s[14]);
}
static void arx_round(uint64_t *s)
{
    arx_columns(s);
    arx_diagonals(s);
}

static inline void readline(uint64_t out[8], const uint8_t *pad, size_t line)
{
    const uint8_t *p = pad + line * MERCA2_LINE_BYTES;
    for (int j = 0; j < 8; ++j)
        out[j] = le64(p + j * 8);
}
static inline void writeline(uint8_t *pad, size_t line, const uint64_t in[8])
{
    uint8_t *p = pad + line * MERCA2_LINE_BYTES;
    for (int j = 0; j < 8; ++j)
        store_le64(p + j * 8, in[j]);
}

static void fill_scratchpad(uint64_t *s, uint8_t *pad)
{
    s[0] ^= C[0];
    s[5] ^= C[1];
    s[10] ^= C[2];
    s[15] ^= C[3];

    for (uint64_t i = 0; i < MERCA2_LINE_COUNT; ++i) {
        uint64_t x = i;

        s[0] += x;
        s[7] ^= rotl64(x, 17);
        s[8] += x ^ C[0];
        s[15] ^= rotl64(x, 41);

        if ((i & 1) == 0) {
            arx_columns(s);
        } else {
            arx_diagonals(s);
        }

        uint64_t line[8];
        for (int j = 0; j < 8; ++j)
            line[j] = s[j] ^ s[j + 8];

        writeline(pad, i, line);

        s[0] += line[3];
        s[1] ^= rotl64(line[4], 11);
        s[2] += line[5];
        s[3] ^= rotl64(line[6], 23);

        s[4] += line[7];
        s[5] ^= rotl64(line[0], 37);
        s[6] += line[1];
        s[7] ^= rotl64(line[2], 53);

        s[8] ^= line[5];
        s[9] += rotl64(line[6], 7);
        s[10] ^= line[7];
        s[11] += rotl64(line[0], 19);

        s[12] ^= line[1];
        s[13] += rotl64(line[2], 31);
        s[14] ^= line[3];
        s[15] += rotl64(line[4], 47);
    }
}

static void bind_scratchpad(uint64_t *s, uint8_t *pad)
{
    for (uint64_t pass = 0; pass < 1; ++pass) {
        s[0] ^= pass + C[4];
        s[8] += (pass + 1) * C[5];
        arx_round(s);

        for (uint64_t block = 0; block < MERCA2_BIND_BLOCK_COUNT; ++block) {
            const uint64_t base_line = block * 64;
            uint64_t head[8];
            readline(head, pad, base_line);

            const uint64_t reference_seed =
                s[0] ^ rotl64(s[7], 19) ^ s[13] ^ head[0] ^ rotl64(head[7], 31) ^
                (block * C[1]) ^ ((pass + 1) * C[6]);

            const uint64_t previous_block = block == 0 ? MERCA2_BIND_BLOCK_COUNT - 1 : block - 1;
            const uint64_t reference_block = block == 0 ? MERCA2_BIND_BLOCK_COUNT - 1 : (reference_seed % block);
            const uint64_t reference_rotation = (reference_seed >> 17) & 63;

            uint64_t acc[8] = {0};

            for (uint64_t line = 0; line < 64; ++line) {
                const uint64_t current_line = base_line + line;
                const uint64_t previous_line = previous_block * 64 + ((line + 63) & 63);
                const uint64_t reference_line = reference_block * 64 + ((line + reference_rotation) & 63);

                uint64_t cur[8], prev[8], ref[8];
                readline(cur, pad, current_line);
                readline(prev, pad, previous_line);
                readline(ref, pad, reference_line);

                const uint64_t line_tag = block ^ (line * C[0]) ^ (pass * C[3]);

                uint64_t bound[8];
                for (int j = 0; j < 8; ++j) {
                    uint64_t x = cur[j] + prev[(j + 1) & 7];
                    uint64_t y = ref[(j + 3) & 7] + s[(j + line) & 15];
                    bound[j] = x ^ rotl64(y, R1[j]) ^ rotl64(line_tag, R2[j]);
                }

                writeline(pad, current_line, bound);

                for (int j = 0; j < 8; ++j)
                    acc[j] ^= bound[j] + rotl64(bound[(j + 1) & 7], R2[j]);
            }

            for (int j = 0; j < 8; ++j) {
                s[j] ^= acc[j] + reference_seed;
                s[j + 8] += rotl64(acc[(j + 3) & 7], R1[j]) ^ block;
            }

            if ((block + 1) % 16 == 0) {
                arx_round(s);
            }
        }

        arx_round(s);
    }
}

static void primary_step(uint64_t *s, uint8_t *pad, uint64_t step, uint64_t *pri_idx, uint64_t *pri_written)
{
    const uint64_t seed =
        s[0] ^ rotl64(s[5], 17) ^ s[10] ^ rotl64(s[15], 41) ^ (step * C[0]);
    const uint64_t idx = seed & MERCA2_LINE_MASK;

    uint64_t mem[8];
    readline(mem, pad, idx);

    for (int j = 0; j < 8; ++j) {
        uint64_t x = mem[j] ^ rotl64(s[j + 8], R1[j]) ^ (step * C[j]);
        s[j] += x;
    }

    for (int j = 0; j < 8; ++j) {
        uint64_t y = s[j] + mem[(j + 3) & 7] + rotl64(s[(j + 5) & 7], R2[j]);
        s[j + 8] = rotl64(s[j + 8] ^ y, R1[(j + 3) & 7]);
    }

    uint64_t written[8];
    for (int j = 0; j < 8; ++j)
        written[j] = mem[j] ^ s[j] ^ rotl64(s[j + 8], R2[j]) ^ (step * C[(j + 1) & 7]);

    writeline(pad, idx, written);

    s[0] ^= written[5];
    s[1] += rotl64(written[6], 9);
    s[2] ^= written[7];
    s[3] += rotl64(written[0], 21);

    s[4] ^= written[1];
    s[5] += rotl64(written[2], 33);
    s[6] ^= written[3];
    s[7] += rotl64(written[4], 45);

    s[8] += written[3];
    s[9] ^= rotl64(written[4], 15);
    s[10] += written[5];
    s[11] ^= rotl64(written[6], 27);

    s[12] += written[7];
    s[13] ^= rotl64(written[0], 39);
    s[14] += written[1];
    s[15] ^= rotl64(written[2], 51);

    *pri_idx = idx;
    memcpy(pri_written, written, 64);
}

static void secondary_step(uint64_t *s, uint8_t *pad, uint64_t step, const uint64_t pri_written[8],
                           uint64_t pri_idx, uint64_t *sec_idx, uint64_t *sec_written)
{
    const uint64_t seed =
        s[2] ^ rotl64(s[7], 23) ^ s[9] ^ rotl64(s[14], 37) ^ pri_written[step & 7] ^ (step * C[3]);
    uint64_t idx = seed & MERCA2_LINE_MASK;
    if (idx == pri_idx) {
        idx ^= 1U;
    }

    uint64_t mem[8];
    readline(mem, pad, idx);

    for (int j = 0; j < 8; ++j) {
        uint64_t z = mem[j] + s[(j + 11) & 15] + (step ^ C[(j + 5) & 7]);
        s[j + 8] += rotl64(z, R2[j]);
    }

    for (int j = 0; j < 8; ++j)
        s[j] = rotl64(s[j] ^ mem[(j + 5) & 7] ^ s[j + 8], R1[j]);

    uint64_t written[8];
    for (int j = 0; j < 8; ++j)
        written[j] = mem[j] + s[j] + rotl64(s[j + 8], R1[(j + 2) & 7]) + (step * C[(j + 6) & 7]);

    writeline(pad, idx, written);

    s[0] += written[7];
    s[1] ^= rotl64(written[0], 13);
    s[2] += written[1];
    s[3] ^= rotl64(written[2], 25);

    s[4] += written[3];
    s[5] ^= rotl64(written[4], 35);
    s[6] += written[5];
    s[7] ^= rotl64(written[6], 49);

    s[8] ^= written[2];
    s[9] += rotl64(written[3], 17);
    s[10] ^= written[4];
    s[11] += rotl64(written[5], 29);

    s[12] ^= written[6];
    s[13] += rotl64(written[7], 43);
    s[14] ^= written[0];
    s[15] += rotl64(written[1], 55);

    *sec_idx = idx;
    memcpy(sec_written, written, 64);
}

static void cross_lane_mix(uint64_t *s, uint64_t step)
{
    s[0] ^= step;
    s[8] += step * C[2];
    arx_round(s);
    arx_round(s);
}

static void checkpoint(uint64_t *s, uint64_t step, uint64_t pri_idx, uint64_t sec_idx,
                       const uint64_t pri_written[8], const uint64_t sec_written[8])
{
    uint8_t in[23 + 24 + 128 + 64 + 64];
    size_t o = 0;
    memcpy(in + o, DOMAIN_CHECK, 23); o += 23;
    store_le64(in + o, step); o += 8;
    store_le64(in + o, pri_idx); o += 8;
    store_le64(in + o, sec_idx); o += 8;
    for (int i = 0; i < 16; ++i) { store_le64(in + o, s[i]); o += 8; }
    for (int i = 0; i < 8; ++i) { store_le64(in + o, pri_written[i]); o += 8; }
    for (int i = 0; i < 8; ++i) { store_le64(in + o, sec_written[i]); o += 8; }

    uint8_t d[64];
    sha3_512_once(in, o, d);
    uint64_t dv[8];
    for (int i = 0; i < 8; ++i)
        dv[i] = le64(d + 8 * i);

    for (int j = 0; j < 8; ++j) {
        s[j] ^= dv[j];
        s[j + 8] += rotl64(dv[(j + 3) & 7], CR[j]);
    }
    arx_round(s);
}

static void mix_scratchpad(uint64_t *s, uint8_t *pad)
{
    uint64_t pri_written[8], sec_written[8];
    uint64_t pri_idx, sec_idx;

    for (uint64_t step = 1; step <= MERCA2_MIX_STEPS; ++step) {
        primary_step(s, pad, step, &pri_idx, pri_written);

        if (step % 16 == 0) {
            secondary_step(s, pad, step, pri_written, pri_idx, &sec_idx, sec_written);

            if (step % 64 == 0) {
                cross_lane_mix(s, step);
            }
            if (step % 1024 == 0) {
                checkpoint(s, step, pri_idx, sec_idx, pri_written, sec_written);
            }
        }
    }
}

static void final_sample(uint64_t *s, const uint8_t *pad)
{
    for (uint64_t sample = 0; sample < 256; ++sample) {
        const uint64_t seed =
            s[0] ^ rotl64(s[5], 17) ^ s[10] ^ rotl64(s[15], 41) ^ (sample * C[0]);
        const uint64_t idx = seed & MERCA2_LINE_MASK;

        uint64_t mem[8];
        readline(mem, pad, idx);

        for (int j = 0; j < 8; ++j) {
            uint64_t x = mem[j] ^ rotl64(s[j + 8], R1[j]) ^ (sample + C[j]);
            s[j] += x;
        }

        for (int j = 0; j < 8; ++j)
            s[j + 8] = rotl64(s[j + 8] ^ s[j] ^ mem[(j + 3) & 7], R2[j]);

        s[0] ^= idx;
        s[8] += rotl64(idx, 29);

        if ((sample + 1) % 16 == 0) {
            arx_round(s);
        }
    }
}

static void finalize_hash(const uint64_t *s, const uint8_t *header, uint8_t out[32])
{
    uint8_t in[18 + 80 + 128];
    size_t o = 0;
    memcpy(in + o, DOMAIN_FINAL, 18); o += 18;
    memcpy(in + o, header, 80); o += 80;
    for (int i = 0; i < 16; ++i) { store_le64(in + o, s[i]); o += 8; }
    sha3_256_once(in, o, out);
}

void merca2_make_header(uint8_t h[80], uint32_t n)
{
    memset(h, 0, 80);
    h[0] = 2;
    for (int i = 0; i < 32; ++i) h[4 + i] = (uint8_t)(n * 31 + i + 1);
    for (int i = 0; i < 32; ++i) h[36 + i] = (uint8_t)(n * 17 + 13 - i);
    uint32_t ts = 1796101200u + n * 150u;
    memcpy(h + 68, &ts, 4);
    h[72] = 0xff; h[73] = 0xff; h[74] = 0x00; h[75] = 0x1d;
    memcpy(h + 76, &n, 4);
}

void mercahash2_hash(const uint8_t header[80], uint8_t *scratchpad, uint8_t out[32])
{
    uint64_t s[16];
    uint8_t in0[100], in1[100], d0[64], d1[64];

    memcpy(in0, DOMAIN_STATE0, 20); memcpy(in0 + 20, header, 80);
    memcpy(in1, DOMAIN_STATE1, 20); memcpy(in1 + 20, header, 80);
    sha3_512_once(in0, 100, d0);
    sha3_512_once(in1, 100, d1);
    for (int i = 0; i < 8; ++i) {
        s[i] = le64(d0 + 8 * i);
        s[i + 8] = le64(d1 + 8 * i);
    }

    fill_scratchpad(s, scratchpad);
    bind_scratchpad(s, scratchpad);
    mix_scratchpad(s, scratchpad);
    final_sample(s, scratchpad);
    finalize_hash(s, header, out);
}
