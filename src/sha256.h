// One-shot SHA-256 (FIPS 180-4) over a contiguous byte buffer, plus SHA-256d
// (double SHA-256, the Bitcoin/Mercatura block identity hash).
// SPDX-License-Identifier: MIT
#ifndef MERCA_SHA256_H
#define MERCA_SHA256_H
#include <stdint.h>
#include <stddef.h>

void sha256_once(const uint8_t *in, size_t n, uint8_t out[32]);
void sha256d(const uint8_t *in, size_t n, uint8_t out[32]);
#endif
