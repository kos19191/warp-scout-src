/* test_unit.c — проверки крипты, пула, конфига и JSON.
 * Аргумент: путь к файлу с векторами HMAC/MAC из Python (опционально):
 *   строка "hmac <key_hex> <msg_hex> <out_hex>"
 *   строка "mac16 <key_hex> <msg_hex> <out_hex>"
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/blake2s.h"
#include "../src/cfg.h"
#include "../src/json.h"
#include "../src/pool.h"
#include "../src/wg.h"
#include "../src/ws_util.h"
#include "monocypher.h"

static int g_fail = 0;

static void check(const char *name, int ok)
{
    printf("  %s %s\n", ok ? "OK " : "FAIL", name);
    if (!ok) g_fail = 1;
}

static int hex_eq(const uint8_t *a, const char *hex, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        if (a[i] != (uint8_t)v) return 0;
    }
    return 1;
}

static int unhex(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex) / 2;
    if (n > cap) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)n;
}

static void test_blake2s(void)
{
    uint8_t out[32];
    ws_blake2s(out, (const uint8_t *)"abc", 3);
    check("blake2s('abc')",
          hex_eq(out, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", 32));

    /* ключевой вывод 16 байт (mac1) — самосогласованность с одноразовым вызовом */
    uint8_t key[32], mac[16], mac2[16];
    memset(key, 0x42, 32);
    ws_blake2s_mac16(mac, key, 32, (const uint8_t *)"hello", 5);
    ws_blake2s_ctx c;
    ws_blake2s_init(&c, 16, key, 32);
    ws_blake2s_update(&c, (const uint8_t *)"hello", 5);
    ws_blake2s_final(&c, mac2);
    check("mac16 streaming == one-shot", memcmp(mac, mac2, 16) == 0);

    /* длинный вход ( > 64 байт, несколько блоков) */
    uint8_t big[200];
    for (int i = 0; i < 200; i++) big[i] = (uint8_t)i;
    uint8_t h1[32], h2[32];
    ws_blake2s(h1, big, 200);
    ws_blake2s_init(&c, 32, NULL, 0);
    ws_blake2s_update(&c, big, 100);
    ws_blake2s_update(&c, big + 100, 100);
    ws_blake2s_final(&c, h2);
    check("blake2s multi-update == one-shot", memcmp(h1, h2, 32) == 0);
}

static void test_x25519(void)
{
    /* RFC 7748 §6.1 */
    uint8_t priv[32], pub[32];
    const char *priv_hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    unhex(priv_hex, priv, 32);
    crypto_x25519_public_key(pub, priv);
    check("x25519 pub (RFC 7748)",
          hex_eq(pub, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", 32));
}

static void test_xchacha_vector(void)
{
    /* draft-irtf-cfrg-xchacha Appendix A.1 через crypto_aead_lock (XChaCha) */
    uint8_t key[32], nonce[24], aad[12];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x80 + i);
    for (int i = 0; i < 24; i++) nonce[i] = (uint8_t)(0x40 + i);
    static const uint8_t aad_vec[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7
    };
    memcpy(aad, aad_vec, 12);
    const char *pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
        "the future, sunscreen would be it.";
    size_t pt_len = strlen(pt);
    uint8_t ct[256], mac[16];
    crypto_aead_lock(ct, mac, key, nonce, aad, 12, (const uint8_t *)pt, pt_len);
    uint8_t full[272];
    memcpy(full, ct, pt_len);
    memcpy(full + pt_len, mac, 16);
    const char *want =
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e"
        "c0875924c1c7987947deafd8780acf49";
    uint8_t want_b[160];
    int wn = unhex(want, want_b, sizeof want_b);
    check("xchacha20poly1305 (Appendix A.1)",
          wn == (int)(pt_len + 16) && memcmp(full, want_b, (size_t)wn) == 0);

    /* обратная операция */
    uint8_t back[256];
    int ok = crypto_aead_unlock(back, mac, key, nonce, aad, 12, ct, pt_len) == 0 &&
             memcmp(back, pt, pt_len) == 0;
    check("xchacha unlock", ok);
}

static void test_hmac_vectors(const char *path)
{
    if (!path) { printf("  SKIP hmac-векторы (нет файла)\n"); return; }
    FILE *f = fopen(path, "r");
    if (!f) { printf("  SKIP hmac-векторы (не открылся)\n"); return; }
    char line[4096];
    int n = 0, ok = 0;
    while (fgets(line, sizeof line, f)) {
        char kind[16], khex[512], mhex[2048], ohex[512];
        if (sscanf(line, "%15s %511s %2047s %511s", kind, khex, mhex, ohex) != 4) continue;
        uint8_t key[256], msg[1024], want[64], got[64];
        int kn = unhex(khex, key, sizeof key);
        int mn = unhex(mhex, msg, sizeof msg);
        int wn = unhex(ohex, want, sizeof want);
        if (kn < 0 || mn < 0 || wn < 0) continue;
        n++;
        if (strcmp(kind, "hmac") == 0 && wn == 32) {
            ws_hmac_blake2s(got, key, (size_t)kn, msg, (size_t)mn);
            if (memcmp(got, want, 32) == 0) ok++;
        } else if (strcmp(kind, "mac16") == 0 && wn == 16) {
            ws_blake2s_mac16(got, key, (size_t)kn, msg, (size_t)mn);
            if (memcmp(got, want, 16) == 0) ok++;
        }
    }
    fclose(f);
    char name[300];
    snprintf(name, sizeof name, "hmac/mac16 векторы из python (%d/%d)", ok, n);
    check(name, n > 0 && ok == n);
}

static void test_tai64n(void)
{
    uint8_t ts[12];
    wg_tai64n(1700000000000LL, ts); /* 2023-11-14T22:13:20Z */
    /* sec = 1700000000 = 0x6553F100 → LE: 00 F1 53 65 00 00 00 00; nsec=0 */
    const uint8_t want[12] = {0x00, 0xF1, 0x53, 0x65, 0x00, 0x00, 0x00, 0x00,
                              0x00, 0x00, 0x00, 0x00};
    check("tai64n", memcmp(ts, want, 12) == 0);
    wg_tai64n(0, ts);
    uint8_t z[12] = {0};
    check("tai64n(0)==0", memcmp(ts, z, 12) == 0);
}

static void test_base64(void)
{
    char enc[64];
    const uint8_t data[] = {0x00, 0x01, 0x02, 0xfb, 0xff, 0xfe};
    int n = ws_b64encode(data, sizeof data, enc, sizeof enc);
    check("b64 encode", n > 0 && strcmp(enc, "AAEC+//+") == 0);
    uint8_t back[64];
    int m = ws_b64decode("AAEC+//+", back, sizeof back);
    check("b64 decode", m == 6 && memcmp(back, data, 6) == 0);
    m = ws_b64decode("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", back, sizeof back);
    check("b64 decode 32B (peer key)", m == 32);
}

static void test_pool(void)
{
    ws_pool_spec_t spec = {0};
    spec.mode = WS_POOL_STRATIFIED;
    spec.samples_per_key = 2;
    spec.max_endpoints = 400;
    spec.seed = 20261119;
    static ws_endpoint_t a[8192], b[8192];
    int na = ws_pool_build(&spec, a, 400);
    int nb = ws_pool_build(&spec, b, 400);
    check("pool: детерминирован", na == nb && na > 0 &&
          memcmp(a, b, sizeof(ws_endpoint_t) * (size_t)na) == 0);
    check("pool: лимит 400 соблюдён", na == 400);

    spec.mode = WS_POOL_FULL;
    spec.max_endpoints = 100000;
    int nf = ws_pool_build(&spec, a, 8192);
    check("pool full = 4 engage + 14×10×52 = 7284", nf == 4 + 14 * 10 * 52);
    check("pool full: engage первым",
          nf > 0 && strcmp(a[0].host, "engage.cloudflareclient.com") == 0 &&
          a[0].port == 2408);

    spec.mode = WS_POOL_EXPLICIT;
    spec.explicit_list = "127.0.0.1:34567, 162.159.192.*:943 # комментарий";
    int ne = ws_pool_build(&spec, a, 100);
    check("pool explicit: 1 + 10", ne == 11 && strcmp(a[0].host, "127.0.0.1") == 0 &&
          a[0].port == 34567 && strcmp(a[1].host, "162.159.192.1") == 0 &&
          a[1].port == 943 && strcmp(a[10].host, "162.159.192.10") == 0);
}

static void test_cfg(void)
{
    const char *path = "/tmp/wilyscout_test.conf";
    FILE *f = fopen(path, "w");
    fprintf(f, "# комментарий\nconfig wilyscout 'main'\n"
               "\toption mtu '1320'\n"
               "\toption dry_run '1'\n"
               "\toption panel_token 'секрет'\n");
    fclose(f);
    check("cfg load", ws_cfg_load(path) == 0);
    check("cfg get", strcmp(ws_cfg_get("mtu", ""), "1320") == 0);
    check("cfg get int", ws_cfg_get_int("mtu", 0) == 1320);
    check("cfg bool", ws_cfg_get_bool("dry_run", 0) == 1);
    check("cfg def", strcmp(ws_cfg_get("нет", "dflt"), "dflt") == 0);
    ws_cfg_set("dns", "1.1.1.1");
    check("cfg save", ws_cfg_save() == 0);
    check("cfg reload", ws_cfg_load(path) == 0 &&
          strcmp(ws_cfg_get("dns", ""), "1.1.1.1") == 0 &&
          strcmp(ws_cfg_get("panel_token", ""), "секрет") == 0);
    remove(path);
}

static void test_json(void)
{
    const char *fixture =
        "{\"privKey\":\"AAAA\",\"peer_pub\":\"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\","
        "\"client_ipv4\":\"172.16.0.2\",\"client_ipv6\":\"2606:4700:110:8f81::1\"}";
    char out[128];
    check("jget privKey", jget_str(fixture, "privKey", out, sizeof out) && strcmp(out, "AAAA") == 0);
    check("jget peer_pub",
          jget_str(fixture, "peer_pub", out, sizeof out) &&
          strcmp(out, "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=") == 0);
    check("jget ipv6",
          jget_str(fixture, "client_ipv6", out, sizeof out) &&
          strcmp(out, "2606:4700:110:8f81::1") == 0);
    check("jget miss", !jget_str(fixture, "нет_такого", out, sizeof out));

    char buf[256];
    jbuf_t j;
    jb_init(&j, buf, sizeof buf);
    jb_open_obj(&j);
    jb_str(&j, "msg", "привет \"мир\"\n");
    jb_int(&j, "n", 42);
    jb_bool(&j, "ok", 1);
    jb_close_obj(&j);
    check("jb write", strcmp(buf,
          "{\"msg\":\"привет \\\"мир\\\"\\n\",\"n\":42,\"ok\":true}") == 0);
}

int main(int argc, char **argv)
{
    printf("wilyscout unit tests\n");
    test_blake2s();
    test_x25519();
    test_xchacha_vector();
    test_hmac_vectors(argc > 1 ? argv[1] : NULL);
    test_tai64n();
    test_base64();
    test_pool();
    test_cfg();
    test_json();
    printf(g_fail ? "ИТОГ: ЕСТЬ ПРОВАЛЫ\n" : "ИТОГ: все OK\n");
    return g_fail;
}
