/* json.h — минимальный разбор/запись JSON (плоские ответы зеркал, DoH, API). */
#ifndef WS_JSON_H
#define WS_JSON_H

#include <stddef.h>

/* Ищет "key": "значение" (первое вхождение). Escapes \\ \" \n \t разбираются.
 * Возвращает 1 + пишет в out (NUL), либо 0. */
int jget_str(const char *js, const char *key, char *out, size_t cap);

/* Строитель JSON-строки. */
typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int err;
} jbuf_t;

void jb_init(jbuf_t *j, char *buf, size_t cap);
void jb_open_obj(jbuf_t *j);
void jb_close_obj(jbuf_t *j);
void jb_open_arr(jbuf_t *j);
void jb_close_arr(jbuf_t *j);
void jb_str(jbuf_t *j, const char *key, const char *val);
void jb_int(jbuf_t *j, const char *key, long long val);
void jb_bool(jbuf_t *j, const char *key, int val);
void jb_raw(jbuf_t *j, const char *raw); /* готовый фрагмент */
void jb_comma(jbuf_t *j);

#endif
