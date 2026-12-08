/* state.h — общее состояние демона (потокобезопасно). */
#ifndef WS_STATE_H
#define WS_STATE_H

#include <pthread.h>
#include <time.h>

#include "pool.h"
#include "scan.h"

typedef enum {
    WS_ST_IDLE = 0,     /* выключен/ждёт */
    WS_ST_SCANNING,     /* идёт подбор */
    WS_ST_CONNECTING,   /* применяем конфиг, ждём handshake */
    WS_ST_CONNECTED,    /* туннель поднят */
    WS_ST_BACKOFF,      /* все точки молчат — повтор через 5 минут */
    WS_ST_ERROR
} ws_state_t;

typedef struct {
    char name[28];
    int ok;   /* 1 открылось, 0 нет, -1 нет данных */
    int ms;
} ws_check_t;

#define WS_MAX_CHECKS 16
#define WS_MAX_SHORTLIST 8

typedef struct {
    pthread_mutex_t mu;
    ws_state_t st;
    char detail[160];

    /* скан */
    int scan_done, scan_total, scan_found;
    int scan_running;

    /* туннель */
    char endpoint[80];          /* применённая точка ip:port */
    time_t handshake_at;        /* момент последнего handshake (0 — нет) */
    unsigned long long rx, tx;
    int applied;                /* мы подняли туннель и обязаны его снять */

    /* проверки */
    time_t checked_at;
    ws_check_t checks[WS_MAX_CHECKS];
    int n_checks;
    int checks_running;
    char exit_ip[46];
    char region[16];            /* например "HEL · RU" → локация из trace */
    int warp_on;                /* -1 данных нет, 0 выкл, 1 вкл */

    /* очередь точек для failover */
    ws_endpoint_t shortlist[WS_MAX_SHORTLIST];
    int n_shortlist;
    int shortlist_pos;
    time_t retry_at;            /* для BACKOFF */

    int dry_run;
} ws_daemon_t;

extern ws_daemon_t g_st;

void ws_state_init(int dry_run);
const char *ws_state_name(ws_state_t s);

#endif
