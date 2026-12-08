/* wg.c — реализация handshake-части WireGuard. */
#include "wg.h"

#include <string.h>

#include "blake2s.h"
#include "monocypher.h"
#include "ws_util.h"

static const char CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const uint8_t LABEL_MAC1[8] = "mac1----";
static const uint8_t LABEL_COOKIE[8] = "cookie--";

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ChaCha20-Poly1305 (IETF, nonce 12 байт), макет WireGuard: ct || mac. */
static void aead_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *pt, size_t pt_len, const uint8_t *aad, size_t aad_len)
{
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, out, out + pt_len, aad, aad_len, pt, pt_len);
    crypto_wipe(&ctx, sizeof ctx);
}

static int aead_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *ct, size_t ct_len, const uint8_t *aad, size_t aad_len)
{
    if (ct_len < 16) return -1;
    size_t pt_len = ct_len - 16;
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    int rc = crypto_aead_read(&ctx, out, ct + pt_len, aad, aad_len, ct, pt_len);
    crypto_wipe(&ctx, sizeof ctx);
    return rc;
}

/* KDF2: (ck', key) из (ck, ikm) — как Blake2s.hmac-цепочка в Kotlin. */
static void kdf2(uint8_t ck_out[32], uint8_t key_out[32],
                 const uint8_t ck[32], const uint8_t *ikm, size_t ikm_len)
{
    uint8_t temp[32], t2[33];
    ws_hmac_blake2s(temp, ck, 32, ikm, ikm_len);
    ws_hmac_blake2s(ck_out, temp, 32, (const uint8_t *)"\x01", 1);
    memcpy(t2, ck_out, 32);
    t2[32] = 0x02;
    ws_hmac_blake2s(key_out, temp, 32, t2, 33);
}

void wg_tai64n(int64_t ms, uint8_t out[12])
{
    int64_t ns_total = ms * 1000000LL;
    int64_t sec = ns_total / 1000000000LL;
    int64_t nsec = ns_total % 1000000000LL;
    uint64_t packed = ((uint64_t)nsec << 2 & 0x3f00000000000000ULL) |
                      ((uint64_t)sec & 0x3fffffffffffffffULL);
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(packed >> (8 * i));
    uint32_t hi = (uint32_t)((uint64_t)nsec >> 62);
    out[8] = (uint8_t)hi;
    out[9] = (uint8_t)(hi >> 8);
    out[10] = (uint8_t)(hi >> 16);
    out[11] = (uint8_t)(hi >> 24);
}

void wg_build_initiation(wg_initiation_t *out,
                         const uint8_t local_priv[32], const uint8_t local_pub[32],
                         const uint8_t peer_pub[32], uint32_t sender_index,
                         const uint8_t *cookie)
{
    static const uint8_t ZERO_NONCE[12] = {0};
    uint8_t ck[32], h[32], key[32], tmp[80];

    /* ck = HASH(CONSTRUCTION); h = HASH(HASH(ck || IDENTIFIER) || peer_static) */
    ws_blake2s(ck, (const uint8_t *)CONSTRUCTION, sizeof CONSTRUCTION - 1);
    memcpy(tmp, ck, 32);
    memcpy(tmp + 32, IDENTIFIER, sizeof IDENTIFIER - 1);
    ws_blake2s(h, tmp, 32 + sizeof IDENTIFIER - 1);
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, peer_pub, 32);
    ws_blake2s(h, tmp, 64);

    /* эфемерная пара */
    uint8_t eph_pub[32];
    ws_random(out->st.eph_priv, 32);
    crypto_x25519_public_key(eph_pub, out->st.eph_priv);

    memset(out->packet, 0, WG_INITIATION_LEN);
    put_le32(out->packet, WG_TYPE_INITIATION);
    put_le32(out->packet + 4, sender_index);
    memcpy(out->packet + 8, eph_pub, 32);

    /* -> e: h = HASH(h || e); ck = KDF1(ck, e) — как в эталонном noise.c */
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, eph_pub, 32);
    ws_blake2s(h, tmp, 64);
    uint8_t temp[32];
    ws_hmac_blake2s(temp, ck, 32, eph_pub, 32);
    ws_hmac_blake2s(ck, temp, 32, (const uint8_t *)"\x01", 1);

    /* es: ck, key = KDF2(ck, DH(eph, peer)) */
    uint8_t dh[32];
    crypto_x25519(dh, out->st.eph_priv, peer_pub);
    kdf2(ck, key, ck, dh, 32);

    /* s: {static} = AEAD(key, 0, local_pub, h) */
    aead_seal(out->packet + 40, key, ZERO_NONCE, local_pub, 32, h, 32);
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, out->packet + 40, 48);
    ws_blake2s(h, tmp, 80);

    /* ss: ck, key = KDF2(ck, DH(local_static, peer)) */
    crypto_x25519(dh, local_priv, peer_pub);
    kdf2(ck, key, ck, dh, 32);

    /* t: {timestamp} = AEAD(key, 0, TAI64N, h) */
    uint8_t ts[12];
    wg_tai64n(ws_wall_ms(), ts);
    aead_seal(out->packet + 88, key, ZERO_NONCE, ts, 12, h, 32);
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, out->packet + 88, 28);
    ws_blake2s(h, tmp, 60);

    /* mac1 = MAC(HASH("mac1----" || peer), packet[0..116)) */
    uint8_t mac1_key_src[40], mac1_key[32], mac[16];
    memcpy(mac1_key_src, LABEL_MAC1, 8);
    memcpy(mac1_key_src + 8, peer_pub, 32);
    ws_blake2s(mac1_key, mac1_key_src, 40);
    ws_blake2s_mac16(mac, mac1_key, 32, out->packet, 116);
    memcpy(out->packet + 116, mac, 16);

    /* mac2 = MAC(cookie, packet[0..132)) если сервер прислал cookie */
    if (cookie) {
        ws_blake2s_mac16(mac, cookie, WG_COOKIE_LEN, out->packet, 132);
        memcpy(out->packet + 132, mac, 16);
    }

    memcpy(out->st.ck, ck, 32);
    memcpy(out->st.h, h, 32);
    memcpy(out->st.local_static_priv, local_priv, 32);
    memcpy(out->st.local_static_pub, local_pub, 32);
    out->st.sender_index = sender_index;
    crypto_wipe(dh, sizeof dh);
}

wg_reply_t wg_consume_response(const uint8_t *pkt, size_t len,
                               const wg_initiation_t *ini,
                               const uint8_t peer_pub[32])
{
    static const uint8_t ZERO_NONCE[12] = {0};
    static const uint8_t PSK[32] = {0};
    wg_reply_t r;
    memset(&r, 0, sizeof r);
    r.kind = WG_REPLY_MALFORMED;

    /* --- cookie reply (64 байта) --- */
    if (len == WG_COOKIE_MSG_LEN && get_le32(pkt) == WG_TYPE_COOKIE) {
        if (get_le32(pkt + 4) != ini->st.sender_index) {
            r.kind = WG_REPLY_MISMATCH;
            return r;
        }
        uint8_t key_src[40];
        memcpy(key_src, LABEL_COOKIE, 8);
        memcpy(key_src + 8, peer_pub, 32);
        uint8_t key[32], cookie[WG_COOKIE_LEN];
        ws_blake2s(key, key_src, 40);
        crypto_aead_ctx ctx;
        crypto_aead_init_x(&ctx, key, pkt + 8); /* nonce — 24 байта из ответа */
        int ok = crypto_aead_read(&ctx, cookie, pkt + 32 + WG_COOKIE_LEN,
                                  ini->packet + 116, 16,   /* AAD = mac1 инициации */
                                  pkt + 32, WG_COOKIE_LEN);
        crypto_wipe(&ctx, sizeof ctx);
        if (ok == 0) {
            memcpy(r.cookie, cookie, WG_COOKIE_LEN);
            r.has_cookie = 1;
        }
        r.kind = WG_REPLY_COOKIE;
        return r;
    }

    /* --- handshake response (92 байта) --- */
    if (len != WG_RESPONSE_LEN || get_le32(pkt) != WG_TYPE_RESPONSE)
        return r; /* MALFORMED */

    r.peer_sender_index = get_le32(pkt + 4);
    if (get_le32(pkt + 8) != ini->st.sender_index) {
        r.kind = WG_REPLY_MISMATCH;
        return r;
    }

    uint8_t ck[32], h[32], temp[32], key[32], tmp[64], dh[32];
    memcpy(ck, ini->st.ck, 32);
    memcpy(h, ini->st.h, 32);

    const uint8_t *resp_eph = pkt + 12;
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, resp_eph, 32);
    ws_blake2s(h, tmp, 64);                        /* h = HASH(h || e) */
    ws_hmac_blake2s(temp, ck, 32, resp_eph, 32);   /* KDF1(ck, e) */
    ws_hmac_blake2s(ck, temp, 32, (const uint8_t *)"\x01", 1);

    crypto_x25519(dh, ini->st.eph_priv, resp_eph); /* ee */
    kdf2(ck, key, ck, dh, 32);                     /* key не нужен */

    crypto_x25519(dh, ini->st.local_static_priv, resp_eph); /* se */
    kdf2(ck, key, ck, dh, 32);                     /* key не нужен */

    /* psk: KDF3. temp = HMAC(ck, PSK); ck = HMAC(temp,1);
     * temp2 = HMAC(temp, ck||2); aead_key = HMAC(temp, temp2||3); h = HASH(h || temp2) */
    ws_hmac_blake2s(temp, ck, 32, PSK, 32);
    ws_hmac_blake2s(ck, temp, 32, (const uint8_t *)"\x01", 1);
    uint8_t temp2_in[33], temp2[32], aead_key[32];
    memcpy(temp2_in, ck, 32);
    temp2_in[32] = 0x02;
    ws_hmac_blake2s(temp2, temp, 32, temp2_in, 33);
    memcpy(temp2_in, temp2, 32);
    temp2_in[32] = 0x03;
    ws_hmac_blake2s(aead_key, temp, 32, temp2_in, 33);
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, temp2, 32);
    ws_blake2s(h, tmp, 64);                        /* h = HASH(h || temp2) */

    /* encrypted_nothing: AEAD(aead_key, 0, ∅, h) — 16 байт тега */
    uint8_t plain[1];
    if (aead_open(plain, aead_key, ZERO_NONCE, pkt + 44, 16, h, 32) != 0) {
        r.kind = WG_REPLY_MISMATCH;
        return r;
    }
    memcpy(tmp, h, 32);
    memcpy(tmp + 32, pkt + 44, 16);
    ws_blake2s(h, tmp, 48);                         /* h = HASH(h || encrypted_nothing) */

    /* mac1 = MAC(HASH("mac1----" || local_static_pub), packet[0..60)) */
    uint8_t mac1_key_src[40], mac1_key[32], mac[16];
    memcpy(mac1_key_src, LABEL_MAC1, 8);
    memcpy(mac1_key_src + 8, ini->st.local_static_pub, 32);
    ws_blake2s(mac1_key, mac1_key_src, 40);
    ws_blake2s_mac16(mac, mac1_key, 32, pkt, 60);
    if (crypto_verify16(mac, pkt + 60) != 0) {
        r.kind = WG_REPLY_MISMATCH;
        return r;
    }

    r.kind = WG_REPLY_RESPONSE;
    return r;
}

void wg_wipe_initiation(wg_initiation_t *ini)
{
    crypto_wipe(ini, sizeof *ini);
}
