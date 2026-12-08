/* test_scan.c — интеграция сканера с fake_warp_endpoint.
 *
 * Аргументы: <peer_pub_b64> <client_priv_b64> host:port [host:port ...]
 * Все host:port, кроме «мёртвых» (127.0.0.1:1), — живые фейковые серверы
 * (с одним и тем же --test-key, поэтому peer_pub общий).
 * Ожидание: все живые приняты (handshake или cookie), мёртвые — нет; порядок — принятые впереди. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/pool.h"
#include "../src/scan.h"
#include "../src/ws_util.h"
#include "monocypher.h"

static int g_progress_done = 0;
static void on_progress(int done, int total, const ws_scan_result_t *r, void *ud)
{
    (void)ud;
    g_progress_done = done;
    printf("  прогресс %d/%d → %s:%d %s rtt=%.0fмс\n", done, total,
           r->ep.host, r->ep.port, ws_verdict_name(r->verdict), r->rtt);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s peer_pub_b64 client_priv_b64 host:port...\n", argv[0]);
        return 2;
    }
    uint8_t peer[32], priv[32];
    if (ws_b64decode(argv[1], peer, sizeof peer) != 32 ||
        ws_b64decode(argv[2], priv, sizeof priv) != 32) {
        fprintf(stderr, "ключи: base64 из 32 байт\n");
        return 2;
    }

    ws_endpoint_t eps[32];
    int n = 0;
    for (int i = 3; i < argc && n < 32; i++) {
        int got = ws_pool_parse_one(argv[i], eps + n, 32 - n);
        if (got == 0) {
            fprintf(stderr, "не разобрал: %s\n", argv[i]);
            return 2;
        }
        n += got;
    }

    static ws_scan_result_t res[64];
    printf("скан %d точек, concurrency=8, attempts=4, timeout=800мс\n", n);
    int got = ws_scan_run(eps, n, priv, peer, 8, 4, 800, 60, res,
                          on_progress, NULL, NULL);
    ws_scan_sort(res, got);

    int accepted = 0, dead = 0, dead_ok = 0;
    printf("результаты (после сортировки):\n");
    for (int i = 0; i < got; i++) {
        int is_dead = (strcmp(res[i].ep.host, "127.0.0.1") == 0 && res[i].ep.port == 1);
        printf("  %s:%d %-10s rtt=%.0fмс replies=%d attempts=%d%s\n",
               res[i].ep.host, res[i].ep.port, ws_verdict_name(res[i].verdict),
               res[i].rtt, res[i].replies, res[i].attempts,
               is_dead ? "  [мёртвый]" : "");
        if (res[i].verdict == WS_VERDICT_HANDSHAKE_OK ||
            res[i].verdict == WS_VERDICT_COOKIE_REPLY) {
            accepted++;
            if (is_dead) dead_ok = 1;
        }
        if (is_dead) dead++;
    }

    int ok = 1;
    if (accepted < 2) { printf("ОШИБКА: принято меньше двух живых\n"); ok = 0; }
    if (dead != 1) { printf("ОШИБКА: ожидался ровно один мёртвый\n"); ok = 0; }
    if (dead_ok) { printf("ОШИБКА: мёртвый порт «принят»\n"); ok = 0; }
    if (got != n) { printf("ОШИБКА: обработано %d из %d\n", got, n); ok = 0; }
    if (g_progress_done != got) { printf("ОШИБКА: прогресс %d != %d\n", g_progress_done, got); ok = 0; }
    /* первый в отсортированном списке — принятый */
    if (got > 0 && res[0].verdict > WS_VERDICT_COOKIE_REPLY) {
        printf("ОШИБКА: первый результат не принят\n");
        ok = 0;
    }
    printf(ok ? "ИТОГ: все OK\n" : "ИТОГ: ЕСТЬ ПРОВАЛЫ\n");
    return ok ? 0 : 1;
}
