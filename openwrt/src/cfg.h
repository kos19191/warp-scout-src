/* cfg.h — конфигурация wilyscoutd в формате UCI (/etc/config/wilyscout).
 *
 * Формат:
 *   config wilyscout 'main'
 *       option mtu '1280'
 *       option dry_run '0'
 * Читается и пишется напрямую (без внешнего uci), чтобы работать и на обычном Linux. */
#ifndef WS_CFG_H
#define WS_CFG_H

#include <stddef.h>

#define WS_CFG_MAX 64
#define WS_KEY_MAX 40
#define WS_VAL_MAX 512

int ws_cfg_load(const char *path);
int ws_cfg_save(void);
const char *ws_cfg_path(void);

/* Возвращает значение или def, если опции нет. */
const char *ws_cfg_get(const char *key, const char *def);
long ws_cfg_get_int(const char *key, long def);
int ws_cfg_get_bool(const char *key, int def);

/* Меняет значение в памяти (save — отдельно). */
void ws_cfg_set(const char *key, const char *val);

/* Копирует все option'ы в JSON-объект (для /api/config). */
void ws_cfg_json(char *out, size_t cap);

/* Опции, которые отдаются/принимаются через панель. */
extern const char *const WS_CFG_EDITABLE[];

#endif
