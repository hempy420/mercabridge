// One-shot SHA3 (SHA3-256 / SHA3-512) over a contiguous byte buffer.
// Ported from Mercatura Core src/crypto/sha3.{h,cpp} (Bitcoin Core / tiny_sha3 KeccakF).
// SPDX-License-Identifier: MIT
#ifndef MERCA_SHA3_H
#define MERCA_SHA3_H
#include <stdint.h>
#include <stddef.h>

void sha3_512_once(const uint8_t *in, size_t n, uint8_t out[64]);
void sha3_256_once(const uint8_t *in, size_t n, uint8_t out[32]);
#endif
