/* keys.c — зеркала warp-api.cfd, кеш и ручной ключ. */
#include "keys.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    if (fetch_fresh(out, err, errcap) == 0) return 0;
    if (load_cached(out) == 0) {
        if (errcap) snprintf(err, errcap, "кеш аккаунта");
        return 0;
    }
    if (errcap && err[0] == 0)
        snprintf(err, errcap, "нет ни зеркал, ни кеша, ни ручного ключа");
    return -1;
}
