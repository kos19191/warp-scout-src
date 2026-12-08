/* blake2s.c — реализация BLAKE2s (порт core/crypto/Blake2s.kt). */
#include "blake2s.h"

#include <string.h>

static const uint32_t IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t SIGMA[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0}
};

static uint32_t rotr32(uint32_t v, int n) { return (v >> n) | (v << (32 - n)); }

static void g(uint32_t v[16], int a, int b, int c, int d, uint32_t x, uint32_t y)
{
    v[a] = v[a] + v[b] + x;
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 7);
}

static void compress(ws_blake2s_ctx *c, int last)
{
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = (uint32_t)c->block[i * 4]
             | ((uint32_t)c->block[i * 4 + 1] << 8)
             | ((uint32_t)c->block[i * 4 + 2] << 16)
             | ((uint32_t)c->block[i * 4 + 3] << 24);
    }
    uint32_t v[16];
    memcpy(v, c->h, 32);
    memcpy(v + 8, IV, 32);
    v[12] ^= (uint32_t)c->counter;
    v[13] ^= (uint32_t)(c->counter >> 32);
    if (last) v[14] = ~v[14];

    for (int r = 0; r < 10; r++) {
        const uint8_t *s = SIGMA[r];
        g(v, 0, 4, 8,12, m[s[0]], m[s[1]]);
        g(v, 1, 5, 9,13, m[s[2]], m[s[3]]);
        g(v, 2, 6,10,14, m[s[4]], m[s[5]]);
        g(v, 3, 7,11,15, m[s[6]], m[s[7]]);
        g(v, 0, 5,10,15, m[s[8]], m[s[9]]);
        g(v, 1, 6,11,12, m[s[10]], m[s[11]]);
        g(v, 2, 7, 8,13, m[s[12]], m[s[13]]);
        g(v, 3, 4, 9,14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++) c->h[i] ^= v[i] ^ v[i + 8];
}

void ws_blake2s_init(ws_blake2s_ctx *c, uint8_t digest_len,
                     const uint8_t *key, size_t key_len)
{
    memset(c, 0, sizeof *c);
    memcpy(c->h, IV, 32);
    c->digest_len = digest_len;
    c->h[0] ^= 0x01010000u | ((uint32_t)key_len << 8) | digest_len;
    if (key && key_len > 0) {
        memcpy(c->block, key, key_len);
        c->block_len = 64; /* ключ — первым полным блоком */
    }
}

void ws_blake2s_update(ws_blake2s_ctx *c, const uint8_t *in, size_t len)
{
    while (len > 0) {
        if (c->block_len == 64) {
            c->counter += 64;
            compress(c, 0);
            c->block_len = 0;
        }
        size_t take = 64 - c->block_len;
        if (take > len) take = len;
        memcpy(c->block + c->block_len, in, take);
        c->block_len += take;
        in += take;
        len -= take;
    }
}

void ws_blake2s_final(ws_blake2s_ctx *c, uint8_t *out)
{
    c->counter += c->block_len;
    memset(c->block + c->block_len, 0, 64 - c->block_len);
    compress(c, 1);
    for (int i = 0; i < c->digest_len; i++)
        out[i] = (uint8_t)(c->h[i >> 2] >> (8 * (i & 3)));
    memset(c, 0, sizeof *c);
}

void ws_blake2s(uint8_t out[32], const uint8_t *in, size_t len)
{
    ws_blake2s_ctx c;
    ws_blake2s_init(&c, 32, NULL, 0);
    ws_blake2s_update(&c, in, len);
    ws_blake2s_final(&c, out);
}

void ws_blake2s_mac16(uint8_t out[16], const uint8_t *key, size_t key_len,
                      const uint8_t *in, size_t len)
{
    ws_blake2s_ctx c;
    ws_blake2s_init(&c, 16, key, key_len);
    ws_blake2s_update(&c, in, len);
    ws_blake2s_final(&c, out);
}

void ws_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t key_len,
                     const uint8_t *in, size_t len)
{
    uint8_t kpad[64];
    memset(kpad, 0, sizeof kpad);
    if (key_len > 64) {
        uint8_t kh[32];
        ws_blake2s(kh, key, key_len);
        memcpy(kpad, kh, 32);
    } else {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5c);
    }
    uint8_t inner[32];
    ws_blake2s_ctx c;
    ws_blake2s_init(&c, 32, NULL, 0);
    ws_blake2s_update(&c, ipad, 64);
    ws_blake2s_update(&c, in, len);
    ws_blake2s_final(&c, inner);

    ws_blake2s_init(&c, 32, NULL, 0);
    ws_blake2s_update(&c, opad, 64);
    ws_blake2s_update(&c, inner, 32);
    ws_blake2s_final(&c, out);
}
