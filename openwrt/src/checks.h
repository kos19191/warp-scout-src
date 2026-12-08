/* checks.h — проверки из-под туннеля: сайты, trace (warp/регион), DNS. */
#ifndef WS_CHECKS_H
#define WS_CHECKS_H

#include "state.h"

/* Прогоняет все проверки, результат пишет в out (cap >= WS_MAX_CHECKS),
 * exit_ip/region/warp_on — из cdn-cgi/trace. Возвращает число проверок. */
int ws_checks_run(ws_check_t *out, int cap,
                  char *exit_ip, size_t ipcap,
                  char *region, size_t regcap,
                  int *warp_on);

#endif
