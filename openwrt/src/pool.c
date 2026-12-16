/* pool.c — пул кандидатов (расслоённая выборка, как в EndpointPool.kt). */
#include "pool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *const WS_AWG_SUBNETS[14] = {
    "162.159.192.", "162.159.195.",
    "8.6.112.", "8.34.70.", "8.34.146.", "8.35.211.", "8.39.125.",
    "8.39.204.", "8.39.214.", "8.47.69.",
    "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99."
};

const int WS_AWG_PORTS[WS_N_PORTS] = {
    /* Стандартные порты WARP — первыми, как их использует десктопный клиент
     * (engage.cloudflareclient.com слушает именно их). */
    2408, 500, 1701, 4500,
    854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939,
    942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
    1074, 1180, 1387, 2506, 3138, 3476, 3581, 3854, 4177, 4198,
    4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854,
    8886
};

const char *const WS_AWG_HOSTNAMES[1] = { "engage.cloudflareclient.com" };

#define N_SUBNETS WS_N_SUBNETS
#define N_PORTS WS_N_PORTS

/* Детерминированный ГПСЧ (xorshift64*) — для воспроизводимой выборки. */
static uint32_t g_rng;
static uint32_t rnd_next(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static int add_ep(ws_endpoint_t *out, int *n, int cap, const char *host, int port)
{
    if (*n >= cap) return 0;
    if (strlen(host) >= WS_HOST_MAX) return 1;
    /* дедупликация */
    for (int i = 0; i < *n; i++)
        if (out[i].port == port && strcmp(out[i].host, host) == 0) return 1;
    snprintf(out[*n].host, WS_HOST_MAX, "%s", host);
    out[*n].port = (uint16_t)port;
    (*n)++;
    return 1;
}

int ws_pool_parse_one(const char *token, ws_endpoint_t *out, int cap)
{
    int n = 0;
    const char *colon = strrchr(token, ':');
    if (!colon) return 0;
    size_t hlen = (size_t)(colon - token);
    char host[WS_HOST_MAX];
    if (hlen >= sizeof host) return 0;
    memcpy(host, token, hlen);
    host[hlen] = 0;
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return 0;

    char base[WS_HOST_MAX];
    char *star = strchr(host, '*');
    if (star) {
        /* "162.159.192.*" → октеты 1..10 */
        snprintf(base, sizeof base, "%.*s", (int)(star - host), host);
        for (int o = 1; o <= 10 && n < cap; o++) {
            char full[WS_HOST_MAX + 8];
            snprintf(full, sizeof full, "%s%d", base, o);
            if (!add_ep(out, &n, cap, full, port)) break;
        }
        return n;
    }
    add_ep(out, &n, cap, host, port);
    return n;
}

int ws_pool_build(const ws_pool_spec_t *spec, ws_endpoint_t *out, int cap)
{
    int n = 0;
    if (cap <= 0) return 0;
    g_rng = spec->seed ? spec->seed : 20261119u;

    if (spec->mode == WS_POOL_EXPLICIT) {
        if (!spec->explicit_list) return 0;
        char list[2048];
        snprintf(list, sizeof list, "%s", spec->explicit_list);
        char *save = NULL;
        for (char *tok = strtok_r(list, ", \t\n", &save); tok && n < cap;
             tok = strtok_r(NULL, ", \t\n", &save)) {
            n += ws_pool_parse_one(tok, out + n, cap - n);
        }
        return n;
    }

    if (spec->mode == WS_POOL_FULL) {
        /* engage — первым, как у десктопного клиента */
        for (int p = 0; p < 4 && n < cap; p++)
            add_ep(out, &n, cap, WS_AWG_HOSTNAMES[0], WS_AWG_PORTS[p]);
        for (int s = 0; s < N_SUBNETS && n < cap; s++) {
            char host[WS_HOST_MAX];
            for (int o = 1; o <= 10 && n < cap; o++) {
                snprintf(host, sizeof host, "%s%d", WS_AWG_SUBNETS[s], o);
                for (int p = 0; p < N_PORTS && n < cap; p++)
                    add_ep(out, &n, cap, host, WS_AWG_PORTS[p]);
            }
        }
        return n;
    }

    /* STRATIFIED: для каждой подсети — свои samplesPerKey октетов,
     * перемешанных детерминированно; по каждому порту — эти октеты. */
    int samples = spec->samples_per_key;
    if (samples < 1) samples = 1;
    if (samples > 10) samples = 10;
    /* engage — первым, как у десктопного клиента (стандартные порты) */
    for (int p = 0; p < 4 && n < cap; p++)
        add_ep(out, &n, cap, WS_AWG_HOSTNAMES[0], WS_AWG_PORTS[p]);
    for (int s = 0; s < N_SUBNETS && n < cap; s++) {
        int octets[10];
        for (int i = 0; i < 10; i++) octets[i] = i + 1;
        /* Fisher–Yates */
        for (int i = 9; i > 0; i--) {
            int j = (int)(rnd_next() % (uint32_t)(i + 1));
            int t = octets[i]; octets[i] = octets[j]; octets[j] = t;
        }
        int take = samples < 10 ? samples : 10;
        /* отсортированные выбранные — как в Kotlin (.sorted()) */
        int chosen[10];
        memcpy(chosen, octets, sizeof(int) * (size_t)take);
        for (int i = 1; i < take; i++) {
            int v = chosen[i], j = i - 1;
            while (j >= 0 && chosen[j] > v) { chosen[j + 1] = chosen[j]; j--; }
            chosen[j + 1] = v;
        }
        char host[WS_HOST_MAX];
        for (int p = 0; p < N_PORTS && n < cap; p++) {
            for (int k = 0; k < take && n < cap; k++) {
                snprintf(host, sizeof host, "%s%d", WS_AWG_SUBNETS[s], chosen[k]);
                add_ep(out, &n, cap, host, WS_AWG_PORTS[p]);
            }
        }
    }
    return n;
}
