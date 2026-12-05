// powcheck: MercaHash V2 digest of an 80-byte block header.
// Test helper used by the mock-node e2e test to verify proof of work with the
// C reference implementation (independent program from the bridge and miner).
// usage: powcheck <header-hex-160> [expected-digest-hex-64]
// Prints the digest. Exit 0 on match (or when no expected value is given), 1 on mismatch.
// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/mercahash2.h"

static int hex2bin(const char *s, uint8_t *out, int n)
{
    for (int i = 0; i < n; i++) {
        int a = s[2 * i], b = s[2 * i + 1];
        int hi = (a >= '0' && a <= '9') ? a - '0' : (a | 32) - 'a' + 10;
        int lo = (b >= '0' && b <= '9') ? b - '0' : (b | 32) - 'a' + 10;
        if (hi < 0 || hi > 15 || lo < 0 || lo > 15) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void bin2hex(const uint8_t *in, int n, char *out)
{
    const char *c = "0123456789abcdef";
    for (int i = 0; i < n; i++) {
        out[2 * i] = c[in[i] >> 4];
        out[2 * i + 1] = c[in[i] & 15];
    }
    out[2 * n] = 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || strlen(argv[1]) != 160) {
        fprintf(stderr, "usage: powcheck <header-hex-160> [expected-digest-hex-64]\n");
        return 2;
    }
    uint8_t hdr[80], out[32];
    // 16 MiB scratchpad: heap, not stack.
    uint8_t *pad = malloc(MERCA2_SCRATCHPAD_BYTES);
    if (!pad) return 2;
    if (hex2bin(argv[1], hdr, 80)) return 2;
    mercahash2_hash(hdr, pad, out);
    char h[65];
    bin2hex(out, 32, h);
    printf("%s\n", h);
    int rc = 0;
    if (argc >= 3) {
        uint8_t exp[32];
        if (hex2bin(argv[2], exp, 32)) { free(pad); return 2; }
        rc = memcmp(out, exp, 32) == 0 ? 0 : 1;
    }
    free(pad);
    return rc;
}
