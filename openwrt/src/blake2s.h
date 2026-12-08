/* blake2s.h — BLAKE2s (RFC 7693) для WireGuard: HASH(32), MAC(16), HMAC-BLAKE2s-256.
 *
 * Своя реализация, потому что Monocypher даёт только BLAKE2b, а протоколу WireGuard
 * нужен BLAKE2s с укороченным (16-байтовым) ключевым выводом для mac1/mac2.
 * Порт kotlin-кода core/crypto/Blake2s.kt; корректность — в tests (векторы + hashlib). */
#ifndef WS_BLAKE2S_H
#define WS_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint8_t block[64];
    size_t block_len;
    uint64_t counter;
    uint8_t digest_len;
} ws_blake2s_ctx;

void ws_blake2s_init(ws_blake2s_ctx *c, uint8_t digest_len,
                     const uint8_t *key, size_t key_len);
void ws_blake2s_update(ws_blake2s_ctx *c, const uint8_t *in, size_t len);
void ws_blake2s_final(ws_blake2s_ctx *c, uint8_t *out);

/* HASH(x) = BLAKE2s-256(x) */
void ws_blake2s(uint8_t out[32], const uint8_t *in, size_t len);

/* MAC(k,x) = Keyed BLAKE2s, 16 байт (mac1/mac2 WireGuard) */
void ws_blake2s_mac16(uint8_t out[16], const uint8_t *key, size_t key_len,
                      const uint8_t *in, size_t len);

/* HMAC-BLAKE2s-256 (RFC 2104 поверх BLAKE2s) — обновление chaining key. */
void ws_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t key_len,
                     const uint8_t *in, size_t len);

#endif
