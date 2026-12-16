/* keys.c — зеркала warp-api.cfd, кеш и ручной ключ. */
#include "keys.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "monocypher.h"
#include "cfg.h"
#include "json.h"
#include "pool.h"
#include "ws_util.h"

/* Те же зеркала и заголовок, что у генератора конфигов (core/keys/KeySource.kt). */
static const char *const MIRRORS[] = {
    "https://warp-workers.warp-api.cfd",
    "https://warp-sub.warp-api.cfd",
    "https://warp-vercel-chi.warp-api.cfd",
    "https://warp-vercel-murex.warp-api.cfd",
    "https://warp-netlify.warp-api.cfd",
    NULL
};

static void cache_path(char *out, size_t cap)
{
    const char *cfgp = ws_cfg_path();
    const char *slash = strrchr(cfgp, '/');
    if (slash) snprintf(out, cap, "%.*s/wilyscout-account.cache",
                        (int)(slash - cfgp), cfgp);
    else snprintf(out, cap, "wilyscout-account.cache");
}

static int parse_account(const char *json, ws_account_t *out)
{
    char priv[80], peer[80];
    if (!jget_str(json, "privKey", priv, sizeof priv)) return -1;
    if (!jget_str(json, "peer_pub", peer, sizeof peer)) return -1;
    if (ws_b64decode(priv, out->priv, 32) != 32) return -1;
    if (ws_b64decode(peer, out->peer, 32) != 32) return -1;
    out->ipv4[0] = 0;
    out->ipv6[0] = 0;
    jget_str(json, "client_ipv4", out->ipv4, sizeof out->ipv4);
    jget_str(json, "client_ipv6", out->ipv6, sizeof out->ipv6);
    if (!out->ipv4[0]) snprintf(out->ipv4, sizeof out->ipv4, "172.16.0.2");
    out->endpoint[0] = 0;
    jget_str(json, "endpoint", out->endpoint, sizeof out->endpoint);
    return 0;
}

/* HTTP через curl — зависимость пакета, поэтому путь всегда доступен. */
static int http_get(const char *url, char *out, size_t cap)
{
    char *argv_curl[] = {
        "curl", "-sf", "-m", "4", "-H", "X-Client: WARP", (char *)url, NULL
    };
    int rc = ws_run(argv_curl, out, cap, 6);
    if (rc == 0 && out[0] == '{') return 0;
    if (cap) out[0] = 0;
    return -1;
}

/* Достаём строку key из раздела section (первый вхождение после него). */
static int section_str(const char *js, const char *section, const char *key,
                       char *out, size_t cap)
{
    const char *sec = strstr(js, section);
    if (!sec) return -1;
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *k = strstr(sec, pat);
    if (!k) return -1;
    const char *c = strchr(k + strlen(pat), ':');
    if (!c) return -1;
    c++;
    while (*c == ' ' || *c == '\t') c++;
    if (*c != '"') return -1;
    c++;
    const char *e = strchr(c, '"');
    if (!e) return -1;
    size_t n = (size_t)(e - c);
    if (n >= cap) n = cap - 1;
    memcpy(out, c, n);
    out[n] = 0;
    return 0;
}

/* Официальная регистрация — как её делает десктопный клиент: ключевая пара
 * генерируется локально, на сервер уходит только публичный ключ; ответ
 * содержит пира (сервера), адрес в туннеле и дефолтную точку входа. */
static int fetch_official(ws_account_t *out, char *err, size_t errcap)
{
    uint8_t priv[32], pub[32], fb[16];
    char pub64[64], fp[33], priv64[64], body[512], resp[4096];
    char peer64[80], ipv4[46], ep[80];

    ws_random(priv, 32);
    crypto_x25519_public_key(pub, priv);
    ws_b64encode(pub, 32, pub64, sizeof pub64);
    ws_random(fb, 16);
    for (int i = 0; i < 16; i++) snprintf(fp + i * 2, 3, "%02x", fb[i]);

    snprintf(body, sizeof body,
             "{\"key\":\"%s\",\"install_id\":\"\",\"fingerprint\":\"%s\","
             "\"tos\":\"2026-01-01T00:00:00Z\",\"model\":\"router\","
             "\"serial_number\":\"\"}", pub64, fp);

    char *argv[] = {
        "curl", "-sf", "-m", "6",
        "-H", "Content-Type: application/json",
        "-H", "User-Agent: okhttp/3.12.1",
        "-d", body,
        "https://api.cloudflareclient.com/v0a2158/reg",
        NULL
    };
    if (ws_run(argv, resp, sizeof resp, 8) != 0 || resp[0] != '{') {
        snprintf(err, errcap, "api.cloudflareclient.com: сеть/ответ");
        return -1;
    }

    if (section_str(resp, "\"peers\"", "public_key", peer64, sizeof peer64) != 0 ||
        section_str(resp, "\"addresses\"", "v4", ipv4, sizeof ipv4) != 0) {
        snprintf(err, errcap, "api.cloudflareclient.com: неожиданный ответ");
        return -1;
    }
    ep[0] = 0;
    section_str(resp, "\"endpoint\"", "v4", ep, sizeof ep);

    if (ws_b64decode(peer64, out->peer, 32) != 32) {
        snprintf(err, errcap, "api.cloudflareclient.com: ключ пира?");
        return -1;
    }
    memcpy(out->priv, priv, 32);
    snprintf(out->ipv4, sizeof out->ipv4, "%s", ipv4);
    out->ipv6[0] = 0;
    snprintf(out->endpoint, sizeof out->endpoint, "%s", ep);
    snprintf(out->source, sizeof out->source, "official");

    /* кеш в том же формате, что у зеркал — чтобы грузился одинаково */
    ws_b64encode(priv, 32, priv64, sizeof priv64);
    char cpath[300], cbody[600];
    cache_path(cpath, sizeof cpath);
    snprintf(cbody, sizeof cbody,
             "{\"privKey\":\"%s\",\"peer_pub\":\"%s\","
             "\"client_ipv4\":\"%s\",\"endpoint\":\"%s\"}",
             priv64, peer64, ipv4, ep);
    FILE *f = fopen(cpath, "w");
    if (f) { fputs(cbody, f); fclose(f); }
    return 0;
}

static int fetch_fresh(ws_account_t *out, char *err, size_t errcap)
{
    char body[4096];
    size_t e = 0;
    for (int i = 0; MIRRORS[i]; i++) {
        if (http_get(MIRRORS[i], body, sizeof body) != 0) {
            e += (size_t)snprintf(err + e, errcap - e, "%s → сеть; ", MIRRORS[i]);
            if (e >= errcap) break;
            continue;
        }
        if (parse_account(body, out) == 0) {
            snprintf(out->source, sizeof out->source, "mirror");
            /* кешируем */
            char cpath[300];
            cache_path(cpath, sizeof cpath);
            FILE *f = fopen(cpath, "w");
            if (f) { fputs(body, f); fclose(f); }
            return 0;
        }
        e += (size_t)snprintf(err + e, errcap - e, "%s → ответ?; ", MIRRORS[i]);
        if (e >= errcap) break;
    }
    return -1;
}

static int load_cached(ws_account_t *out)
{
    char cpath[300];
    cache_path(cpath, sizeof cpath);
    FILE *f = fopen(cpath, "r");
    if (!f) return -1;
    char body[4096];
    size_t n = fread(body, 1, sizeof body - 1, f);
    fclose(f);
    body[n] = 0;
    if (parse_account(body, out) != 0) return -1;
    snprintf(out->source, sizeof out->source, "cache");
    return 0;
}

static int load_manual(ws_account_t *out)
{
    const char *priv = ws_cfg_get("private_key", "");
    if (!priv || strlen(priv) < 40) return -1;
    if (ws_b64decode(priv, out->priv, 32) != 32) return -1;
    const char *peer = ws_cfg_get("peer_public", WS_WARP_PEER_PUBLIC);
    if (ws_b64decode(peer, out->peer, 32) != 32) return -1;
    snprintf(out->ipv4, sizeof out->ipv4, "%s",
             ws_cfg_get("address", "172.16.0.2"));
    out->ipv6[0] = 0;
    snprintf(out->source, sizeof out->source, "manual");
    return 0;
}

int ws_keys_load(ws_account_t *out, char *err, size_t errcap)
{
    memset(out, 0, sizeof *out);
    if (errcap) err[0] = 0;

    /* ручной ключ имеет приоритет, если задан явно (удобно для тестов и своих конфигов) */
    const char *manual = ws_cfg_get("private_key", "");
    if (manual && strlen(manual) >= 40 && load_manual(out) == 0) {
        if (errcap) snprintf(err, errcap, "ручной ключ из конфига");
        return 0;
    }
    /* Как у десктопного клиента: сначала уже сохранённый аккаунт,
     * затем официальная регистрация, затем зеркала. */
    if (load_cached(out) == 0) {
        if (errcap) snprintf(err, errcap, "кеш аккаунта");
        return 0;
    }
    if (fetch_official(out, err, errcap) == 0) return 0;
    if (fetch_fresh(out, err, errcap) == 0) return 0;
    if (errcap && err[0] == 0)
        snprintf(err, errcap, "нет регистрации, зеркал и кеша");
    return -1;
}
