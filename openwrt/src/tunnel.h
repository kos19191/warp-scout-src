/* tunnel.h — подъём/снятие ядревого WireGuard-туннеля на роутере.
 *
 * Порядок критичен: сначала bypass-/32 маршрута к точке WARP через физический
 * шлюз (иначе внешние пакеты уйдут сами в себя), затем wg set, затем маршруты
 * полного туннеля 0.0.0.0/1 + 128.0.0.0/1 — системный default не трогается. */
#ifndef WS_TUNNEL_H
#define WS_TUNNEL_H

#include <stddef.h>

#include "keys.h"

/* Применяет конфигурацию и поднимает интерфейс. endpoint — "ip:port" (уже IP!).
 * В dry_run всё логируется и не выполняется. 0 — успех. */
int ws_tunnel_up(const char *endpoint, const ws_account_t *acc,
                 char *err, size_t errcap);

/* Снимает всё, что поднимали (маршруты, интерфейс, dns). */
int ws_tunnel_down(void);

/* Возраст последнего handshake в секундах. -1 — wg недоступен/нет данных. */
int ws_tunnel_handshake_age(void);

/* Трафик в байтах (rx, tx). */
void ws_tunnel_stats(unsigned long long *rx, unsigned long long *tx);

/* Ждёт появления свежего handshake (сек). 0 — успех. */
int ws_tunnel_wait_handshake(int timeout_s);

/* Принудительная переотправка handshake (смена/повтор endpoint). */
void ws_tunnel_rehandshake(void);

/* Резолвит hostname точки в IP (нужен до tunnel_up). 0 — успех. */
int ws_resolve_ipv4(const char *host, char *out, size_t cap);

#endif
