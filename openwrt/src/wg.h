/* wg.h — handshake-часть WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s).
 *
 * Туннель ядра не нужен: только собрать валидную инициацию (148 байт), чтобы живой
 * WireGuard-сервер ответил, и проверить ответ (92) / cookie reply (64) — это и есть
 * «endpoint жив и наш ключ принят» на уровне криптографии, а не «порт открывает UDP».
 * Порт core/wg/Wg.kt; сверяется с независимой реализацией tools/fake_warp_endpoint.py. */
#ifndef WS_WG_H
#define WS_WG_H

#include <stddef.h>
#include <stdint.h>

#define WG_TYPE_INITIATION 1
#define WG_TYPE_RESPONSE   2
#define WG_TYPE_COOKIE     3
#define WG_TYPE_TRANSPORT  4

#define WG_INITIATION_LEN 148
#define WG_RESPONSE_LEN   92
#define WG_COOKIE_MSG_LEN 64
#define WG_COOKIE_LEN     16

/* Состояние handshake, нужное чтобы проверить ответ сервера. */
typedef struct {
    uint8_t ck[32];
    uint8_t h[32];
    uint8_t local_static_priv[32];
    uint8_t local_static_pub[32];
    uint8_t eph_priv[32];
    uint32_t sender_index;
} wg_hs_t;

typedef struct {
    uint8_t packet[WG_INITIATION_LEN];
    wg_hs_t st;
} wg_initiation_t;

/* Собирает handshake initiation. cookie — mac2 (16 байт) либо NULL.
 * local_priv/local_pub — ключ аккаунта, peer_pub — публичный ключ сервера. */
void wg_build_initiation(wg_initiation_t *out,
                         const uint8_t local_priv[32], const uint8_t local_pub[32],
                         const uint8_t peer_pub[32], uint32_t sender_index,
                         const uint8_t *cookie /*16 или NULL*/);

typedef enum {
    WG_REPLY_RESPONSE = 0, /* handshake response, AEAD-тег сошёлся */
    WG_REPLY_COOKIE,       /* cookie reply: сервер жив, нужен mac2 */
    WG_REPLY_MALFORMED,    /* не тот формат */
    WG_REPLY_MISMATCH      /* чужой/битый ответ (не наш индекс, не тот тег) */
} wg_reply_kind_t;

typedef struct {
    wg_reply_kind_t kind;
    uint32_t peer_sender_index; /* sender_index сервера (адрес для transport) */
    uint8_t cookie[WG_COOKIE_LEN];
    int has_cookie;
} wg_reply_t;

/* Разбор и криптографическая проверка ответа сервера.
 * Возвращает WG_REPLY_RESPONSE только если AEAD-тег encrypted_nothing сошёлся —
 * на той стороне реально сидит WireGuard с приватным ключом от нашего peer_pub. */
wg_reply_t wg_consume_response(const uint8_t *pkt, size_t len,
                               const wg_initiation_t *ini,
                               const uint8_t peer_pub[32]);

/* TAI64N (12 байт) из unix-времени в мс. */
void wg_tai64n(int64_t wall_ms, uint8_t out[12]);

/* Затирает чувствительное состояние. */
void wg_wipe_initiation(wg_initiation_t *ini);

#endif
