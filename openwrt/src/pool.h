/* pool.h — пул кандидатов «IP:порт» для подбора (порт core/net/EndpointPool.kt). */
#ifndef WS_POOL_H
#define WS_POOL_H

#include <stddef.h>
#include <stdint.h>

#define WS_HOST_MAX 64

typedef struct {
    char host[WS_HOST_MAX]; /* IPv4-литерал либо hostname */
    uint16_t port;
} ws_endpoint_t;

/* Подсети, порты и октеты — как в приложении (документация WARP-генератора). */
#define WS_N_SUBNETS 14
#define WS_N_PORTS 52

extern const char *const WS_AWG_SUBNETS[WS_N_SUBNETS];
extern const int WS_AWG_PORTS[WS_N_PORTS];
extern const char *const WS_AWG_HOSTNAMES[1];

#define WS_WARP_PEER_PUBLIC "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

typedef enum {
    WS_POOL_STRATIFIED = 0, /* по samplesPerKey октетов на пару (подсеть, порт) */
    WS_POOL_FULL,           /* полный перебор подсеть×октет×порт */
    WS_POOL_EXPLICIT        /* только список из config: endpoints */
} ws_pool_mode_t;

typedef struct {
    ws_pool_mode_t mode;
    int samples_per_key;  /* STRATIFIED */
    int max_endpoints;    /* лимит пула */
    uint32_t seed;        /* детерминированное перемешивание */
    const char *explicit_list; /* EXPLICIT: строки "ip:port, host:port" */
} ws_pool_spec_t;

/* Строит пул. Возвращает число точек (<= cap). */
int ws_pool_build(const ws_pool_spec_t *spec, ws_endpoint_t *out, int cap);

/* Разбор одной строки "host:port" (также "a.b.c.*:p" → октеты 1..10). */
int ws_pool_parse_one(const char *token, ws_endpoint_t *out, int cap);

#endif
