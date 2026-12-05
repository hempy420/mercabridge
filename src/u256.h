// 256-bit target math for MercaHash mining, little-endian word order (w[0] = least
// significant). All operations are exact integers, per MCA-STRATUM.md ("compared as a
// little-endian uint256 against the target", i.e. Bitcoin / cpuminer valid_hash
// semantics: raw hash byte 0 is the least significant byte of the number).
// Header-only; no __int128 so it builds the same on Linux gcc and Windows mingw (32 or 64).
// SPDX-License-Identifier: MIT
#ifndef MERCA_U256_H
#define MERCA_U256_H
#include <stdint.h>
#include <string.h>

typedef struct {
    uint64_t w[4];
} u256;

// h <= t, numeric, most-significant word first.
static inline int u256_leq(const u256 *h, const u256 *t) {
    for (int i = 3; i >= 0; i--)
        if (h->w[i] != t->w[i]) return h->w[i] < t->w[i];
    return 1;
}

// Same, with h and t as raw little-endian byte strings (byte 0 = least significant).
static inline int u256_leq_bytes(const uint8_t h[32], const uint8_t t[32]) {
    u256 a = {0}, b = {0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) {
            a.w[i] |= (uint64_t)h[8 * i + j] << (8 * j);
            b.w[i] |= (uint64_t)t[8 * i + j] << (8 * j);
        }
    return u256_leq(&a, &b);
}

static inline void u256_to_le_bytes(const u256 *x, uint8_t out[32]) {
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) out[8 * i + j] = (uint8_t)(x->w[i] >> (8 * j));
}

// 64x64 -> 128 bit product, 32-bit limb math (portable, no __int128).
static inline void u64mul(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi) {
    uint64_t a0 = a & 0xFFFFFFFFu, a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFu, b1 = b >> 32;
    uint64_t p0 = a0 * b0, p1 = a0 * b1, p2 = a1 * b0, p3 = a1 * b1;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFu) + (p2 & 0xFFFFFFFFu);
    *lo = (p0 & 0xFFFFFFFFu) | (mid << 32);
    *hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

// (rem * 2^64 + x) / d, d >= 1 and rem < d. Returns the quotient, *remout the remainder.
static inline uint64_t u256div_step(uint64_t rem, uint64_t x, uint64_t d, uint64_t *remout) {
    uint64_t q = 0;
    for (int i = 0; i < 64; i++) {
        int bit = 63 - i;
        rem = (rem << 1) | ((x >> bit) & 1u);
        if (rem >= d) {
            rem -= d;
            q |= (uint64_t)1 << bit;
        }
    }
    *remout = rem;
    return q;
}

// Share target = floor(diff1 * 1e9 / round(difficulty * 1e9)), the MCA-STRATUM.md formula,
// where diff1 = 0x00000000ffff0000... (2^224 - 2^208, Bitcoin diff1; difficulty 1 = 2^32
// expected hashes, so 1e-6 = 4295 hashes per share).
// Exact integer math. (diff1 * 1e9 < 2^256, so the result always fits; the all-ones clamp
// is only a guard against absurd inputs.)
static inline void u256_share_target(double diff, u256 *out) {
    uint64_t d1w[4] = {0, 0, 0, 0x0000FFFF0000ull}; // 2^224 - 2^208
    const uint64_t S = 1000000000ull;
    uint64_t a[5] = {0, 0, 0, 0, 0}; // d1 * 1e9, 5 words (top word 0 here)
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t lo, hi;
        u64mul(d1w[i], S, &lo, &hi);
        a[i] = lo + carry;
        carry = hi + (a[i] < lo ? 1 : 0);
    }
    a[4] = carry;
    uint64_t D = (uint64_t)(diff * 1e9 + 0.5); // round(diff * 1e9); pools use >= 1e-9
    if (D < 1) D = 1;
    if (a[4] / D) { // cannot happen for real difficulties; clamp
        out->w[0] = out->w[1] = out->w[2] = out->w[3] = UINT64_MAX;
        return;
    }
    uint64_t rem = a[4] % D, q[4];
    for (int i = 3; i >= 0; i--) q[i] = u256div_step(rem, a[i], D, &rem);
    out->w[0] = q[0]; out->w[1] = q[1]; out->w[2] = q[2]; out->w[3] = q[3];
}

// Bitcoin setCompact: nBits -> network target (all-ones for e <= 3 or overflow).
static inline void u256_set_compact(uint32_t nbits, u256 *out) {
    int e = (nbits >> 24) & 0xFF;
    uint32_t m = nbits & 0x007FFFFF;
    memset(out, 0, sizeof *out);
    if (e <= 3 || !m) {
        if (!m) return;
        out->w[0] = out->w[1] = out->w[2] = out->w[3] = UINT64_MAX;
        return;
    }
    int shift = 8 * (e - 3);
    for (int b = 0; b < 24; b++) {
        if (!((m >> b) & 1u)) continue;
        int pos = b + shift;
        if (pos >= 256) {
            out->w[0] = out->w[1] = out->w[2] = out->w[3] = UINT64_MAX;
            return;
        }
        out->w[pos / 64] |= (uint64_t)1 << (pos % 64);
    }
}

#endif
