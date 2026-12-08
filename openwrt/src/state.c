/* state.c */
#include "state.h"

#include <stdio.h>
#include <string.h>

ws_daemon_t g_st;

void ws_state_init(int dry_run)
{
    memset(&g_st, 0, sizeof g_st);
    pthread_mutex_init(&g_st.mu, NULL);
    g_st.st = WS_ST_IDLE;
    g_st.warp_on = -1;
    g_st.dry_run = dry_run;
    snprintf(g_st.detail, sizeof g_st.detail, "%s",
             dry_run ? "dry-run: настройки не применяются" : "не подключено");
}

const char *ws_state_name(ws_state_t s)
{
    switch (s) {
    case WS_ST_IDLE: return "выключен";
    case WS_ST_SCANNING: return "подбор";
    case WS_ST_CONNECTING: return "подключение";
    case WS_ST_CONNECTED: return "подключено";
    case WS_ST_BACKOFF: return "пауза";
    default: return "ошибка";
    }
}
