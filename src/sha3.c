// One-shot SHA3 (SHA3-256 / SHA3-512). KeccakF1600 ported verbatim from
// Mercatura Core src/crypto/sha3.cpp (Bitcoin Core / tiny_sha3).
// SPDX-License-Identifier: MIT
#include "sha3.h"
#include <string.h>

static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void keccakf1600(uint64_t st[25])
{
    static const uint64_t RNDC[24] = {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t bc0, bc1, bc2, bc3, bc4, t;

        bc0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        bc1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        bc2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        bc3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        bc4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];
        t = bc4 ^ (bc1 << 1 | bc1 >> 63); st[0] ^= t; st[5] ^= t; st[10] ^= t; st[15] ^= t; st[20] ^= t;
        t = bc0 ^ (bc2 << 1 | bc2 >> 63); st[1] ^= t; st[6] ^= t; st[11] ^= t; st[16] ^= t; st[21] ^= t;
        t = bc1 ^ (bc3 << 1 | bc3 >> 63); st[2] ^= t; st[7] ^= t; st[12] ^= t; st[17] ^= t; st[22] ^= t;
        t = bc2 ^ (bc4 << 1 | bc4 >> 63); st[3] ^= t; st[8] ^= t; st[13] ^= t; st[18] ^= t; st[23] ^= t;
        t = bc3 ^ (bc0 << 1 | bc0 >> 63); st[4] ^= t; st[9] ^= t; st[14] ^= t; st[19] ^= t; st[24] ^= t;

        t = st[1];
        bc0 = st[10]; st[10] = (t << 1 | t >> 63); t = bc0;
        bc0 = st[7];  st[7]  = (t << 3 | t >> 61); t = bc0;
        bc0 = st[11]; st[11] = (t << 6 | t >> 58); t = bc0;
        bc0 = st[17]; st[17] = (t << 10 | t >> 54); t = bc0;
        bc0 = st[18]; st[18] = (t << 15 | t >> 49); t = bc0;
        bc0 = st[3];  st[3]  = (t << 21 | t >> 43); t = bc0;
        bc0 = st[5];  st[5]  = (t << 28 | t >> 36); t = bc0;
        bc0 = st[16]; st[16] = (t << 36 | t >> 28); t = bc0;
        bc0 = st[8];  st[8]  = (t << 45 | t >> 19); t = bc0;
        bc0 = st[21]; st[21] = (t << 55 | t >> 9);  t = bc0;
        bc0 = st[24]; st[24] = (t << 2 | t >> 62);  t = bc0;
        bc0 = st[4];  st[4]  = (t << 14 | t >> 50); t = bc0;
        bc0 = st[15]; st[15] = (t << 27 | t >> 37); t = bc0;
        bc0 = st[23]; st[23] = (t << 41 | t >> 23); t = bc0;
        bc0 = st[19]; st[19] = (t << 56 | t >> 8);  t = bc0;
        bc0 = st[13]; st[13] = (t << 8 | t >> 56);  t = bc0;
        bc0 = st[12]; st[12] = (t << 25 | t >> 39); t = bc0;
        bc0 = st[2];  st[2]  = (t << 43 | t >> 21); t = bc0;
        bc0 = st[20]; st[20] = (t << 62 | t >> 2);  t = bc0;
        bc0 = st[14]; st[14] = (t << 18 | t >> 46); t = bc0;
        bc0 = st[22]; st[22] = (t << 39 | t >> 25); t = bc0;
        bc0 = st[9];  st[9]  = (t << 61 | t >> 3);  t = bc0;
        bc0 = st[6];  st[6]  = (t << 20 | t >> 44); t = bc0;
        st[1] = (t << 44 | t >> 20);

        bc0 = st[0]; bc1 = st[1]; bc2 = st[2]; bc3 = st[3]; bc4 = st[4];
        st[0] = bc0 ^ (~bc1 & bc2) ^ RNDC[round];
        st[1] = bc1 ^ (~bc2 & bc3);
        st[2] = bc2 ^ (~bc3 & bc4);
        st[3] = bc3 ^ (~bc4 & bc0);
        st[4] = bc4 ^ (~bc0 & bc1);
        bc0 = st[5]; bc1 = st[6]; bc2 = st[7]; bc3 = st[8]; bc4 = st[9];
        st[5] = bc0 ^ (~bc1 & bc2);
        st[6] = bc1 ^ (~bc2 & bc3);
        st[7] = bc2 ^ (~bc3 & bc4);
        st[8] = bc3 ^ (~bc4 & bc0);
        st[9] = bc4 ^ (~bc0 & bc1);
        bc0 = st[10]; bc1 = st[11]; bc2 = st[12]; bc3 = st[13]; bc4 = st[14];
        st[10] = bc0 ^ (~bc1 & bc2);
        st[11] = bc1 ^ (~bc2 & bc3);
        st[12] = bc2 ^ (~bc3 & bc4);
        st[13] = bc3 ^ (~bc4 & bc0);
        st[14] = bc4 ^ (~bc0 & bc1);
        bc0 = st[15]; bc1 = st[16]; bc2 = st[17]; bc3 = st[18]; bc4 = st[19];
        st[15] = bc0 ^ (~bc1 & bc2);
        st[16] = bc1 ^ (~bc2 & bc3);
        st[17] = bc2 ^ (~bc3 & bc4);
        st[18] = bc3 ^ (~bc4 & bc0);
        st[19] = bc4 ^ (~bc0 & bc1);
        bc0 = st[20]; bc1 = st[21]; bc2 = st[22]; bc3 = st[23]; bc4 = st[24];
        st[20] = bc0 ^ (~bc1 & bc2);
        st[21] = bc1 ^ (~bc2 & bc3);
        st[22] = bc2 ^ (~bc3 & bc4);
        st[23] = bc3 ^ (~bc4 & bc0);
        st[24] = bc4 ^ (~bc0 & bc1);
    }
}

static void sha3_once(uint64_t st[25], const uint8_t *in, size_t n, unsigned rate_words, unsigned out_words)
{
    size_t rate_bytes = (size_t)rate_words * 8;
    size_t i = 0;
    memset(st, 0, 25 * sizeof(uint64_t));
    while (i + rate_bytes <= n) {
        for (unsigned w = 0; w < rate_words; ++w)
            st[w] ^= le64(in + i + (size_t)w * 8);
        keccakf1600(st);
        i += rate_bytes;
    }
    size_t rem = n - i;
    for (size_t b = 0; b < rem; ++b)
        st[b / 8] ^= (uint64_t)in[i + b] << (8 * (b & 7));
    st[rem / 8] ^= 0x06ULL << (8 * (rem & 7));
    st[rate_words - 1] ^= 0x8000000000000000ULL;
    keccakf1600(st);
    (void)out_words;
}

void sha3_512_once(const uint8_t *in, size_t n, uint8_t out[64])
{
    uint64_t st[25];
    sha3_once(st, in, n, 9, 8);
    for (unsigned i = 0; i < 8; ++i) {
        out[i * 8 + 0] = (uint8_t)(st[i] >> 0);
        out[i * 8 + 1] = (uint8_t)(st[i] >> 8);
        out[i * 8 + 2] = (uint8_t)(st[i] >> 16);
        out[i * 8 + 3] = (uint8_t)(st[i] >> 24);
        out[i * 8 + 4] = (uint8_t)(st[i] >> 32);
        out[i * 8 + 5] = (uint8_t)(st[i] >> 40);
        out[i * 8 + 6] = (uint8_t)(st[i] >> 48);
        out[i * 8 + 7] = (uint8_t)(st[i] >> 56);
    }
}

void sha3_256_once(const uint8_t *in, size_t n, uint8_t out[32])
{
    uint64_t st[25];
    sha3_once(st, in, n, 17, 4);
    for (unsigned i = 0; i < 4; ++i) {
        out[i * 8 + 0] = (uint8_t)(st[i] >> 0);
        out[i * 8 + 1] = (uint8_t)(st[i] >> 8);
        out[i * 8 + 2] = (uint8_t)(st[i] >> 16);
        out[i * 8 + 3] = (uint8_t)(st[i] >> 24);
        out[i * 8 + 4] = (uint8_t)(st[i] >> 32);
        out[i * 8 + 5] = (uint8_t)(st[i] >> 40);
        out[i * 8 + 6] = (uint8_t)(st[i] >> 48);
        out[i * 8 + 7] = (uint8_t)(st[i] >> 56);
    }
}
