/* scan.h — параллельный подбор точек входа настоящим WireGuard-handshake.
 *
 * Как в приложении: каждой конечной точке — до N инициаций, ответ принимается на любую;
 * молчание и ICMP «порт закрыт» различаются; параллельно — до 64 сокетов (poll).
 * Мусорные пакеты AWG не шлём: скан идёт под профиль none — его и принимает ядро. */
#ifndef WS_SCAN_H
#define WS_SCAN_H

#include <stdint.h>

#include "pool.h"

typedef enum {
    WS_VERDICT_HANDSHAKE_OK = 0, /* валидный handshake response */
    WS_VERDICT_COOKIE_REPLY,     /* живой сервер, но под нагрузкой (cookie) */
    WS_VERDICT_UDP_CLOSED,       /* ICMP port unreachable — порт закрыт */
    WS_VERDICT_UDP_SILENT,       /* тишина — сеть теряет или фильтрует */
    WS_VERDICT_ERROR             /* ошибка сокета/DNS */
} ws_verdict_t;

typedef struct {
    ws_endpoint_t ep;
    ws_verdict_t verdict;
    double rtt;      /* RTT принятой пробы, -1 если не принято */
    int replies;     /* сколько положительных ответов */
    int attempts;    /* сколько инициаций отправлено */
} ws_scan_result_t;

typedef void (*ws_scan_progress_fn)(int done, int total,
                                    const ws_scan_result_t *result, void *ud);

/* Прогоняет пул. Блокирующая (вызывать из worker-потока).
 * Возвращает число обработанных точек; *cancel — флаг отмены (1 → останов). */
int ws_scan_run(const ws_endpoint_t *eps, int n,
                const uint8_t priv[32], const uint8_t peer_pub[32],
                int concurrency, int attempts, int timeout_ms, int between_ms,
                ws_scan_result_t *out,
                ws_scan_progress_fn cb, void *ud,
                volatile int *cancel);

/* Сортировка результатов: принятые вперёд (handshake > cookie), затем RTT. */
void ws_scan_sort(ws_scan_result_t *r, int n);

const char *ws_verdict_name(ws_verdict_t v);

#endif
