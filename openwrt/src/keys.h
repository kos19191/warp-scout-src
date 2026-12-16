/* keys.h — получение ключей аккаунта WARP (зеркала → кеш → ручной). */
#ifndef WS_KEYS_H
#define WS_KEYS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t priv[32];
    uint8_t peer[32];      /* публичный ключ сервера */
    char ipv4[46];         /* адрес в туннеле */
    char ipv6[64];         /* пусто, если не нужен */
    char endpoint[80];     /* дефолтная точка входа из регистрации (может быть пусто) */
    char source[32];       /* откуда ключ: official / mirror / cache / manual */
} ws_account_t;

/* Основной путь как в приложении: свежий с зеркал → кеш → ручной из конфига.
 * Возвращает 0 если ключ собран, -1 если ничего нет (err — причина). */
int ws_keys_load(ws_account_t *out, char *err, size_t errcap);

#endif
