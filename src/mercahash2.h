// MercaHash V2 CPU reference (mainnet algorithm, live since 1 Dec 2026).
// C11 port of Mercatura Core src/crypto/mercahash_v2.cpp (mechanical transform of the
// verified V1 engine). 16 MiB scratchpad, 262,144 x 64 B lines, 16,384 mix steps.
// SPDX-License-Identifier: MIT
#ifndef MERCA2_H
#define MERCA2_H
#include <stdint.h>

#define MERCA2_HEADER_SIZE 80
#define MERCA2_OUTPUT_SIZE 32
#define MERCA2_SCRATCHPAD_BYTES (16u * 1024u * 1024u)
#define MERCA2_LINE_BYTES 64
#define MERCA2_LINE_WORDS 8
#define MERCA2_LINE_COUNT (MERCA2_SCRATCHPAD_BYTES / MERCA2_LINE_BYTES) // 262144
#define MERCA2_LINE_MASK (MERCA2_LINE_COUNT - 1)                       // 0x3FFFF
#define MERCA2_BIND_BLOCK_COUNT (MERCA2_SCRATCHPAD_BYTES / 4096u)      // 4096
#define MERCA2_MIX_STEPS 16384u

// Deterministic test header (MakeHeader, same as the research repo's driver_v2.cpp).
void merca2_make_header(uint8_t h[MERCA2_HEADER_SIZE], uint32_t n);

void mercahash2_hash(const uint8_t header[MERCA2_HEADER_SIZE], uint8_t *scratchpad, uint8_t out[MERCA2_OUTPUT_SIZE]);
#endif
