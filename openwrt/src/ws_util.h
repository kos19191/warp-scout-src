/* ws_util.h — общие утилиты wilyscoutd: журнал, base64, время, подпроцессы. */
#ifndef WS_UTIL_H
#define WS_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>

/* ---------------------------------------------------------------- журнал */

#define WS_JOURNAL_LINES 1024
#define WS_JOURNAL_WIDTH 208

/* Пишет строку в журнал (кольцевой буфер) и дублирует в stderr. */
void wlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void wlog_clear(void);

/* Копирует последние n строк журнала в JSON-массив (с экранированием).
 * Возвращает размер записи. При нехватке места обрезает. */
size_t ws_journal_json(char *out, size_t cap, int n);

/* ---------------------------------------------------------------- время */

int64_t ws_now_ms(void);
time_t ws_now(void);
/* Настоящее (wall-clock) время в мс — для TAI64N. */
int64_t ws_wall_ms(void);

/* ---------------------------------------------------------------- random */

/* CSPRNG из /dev/urandom. 0 — успех. */
int ws_random(void *buf, size_t n);

/* ------------------------------------------------------------- base64 */

/* Декодирует base64 (пробелы пропускаются). Возвращает длину или -1. */
int ws_b64decode(const char *in, uint8_t *out, size_t outcap);
/* Кодирует в base64. Возвращает длину или -1 (мало места). */
int ws_b64encode(const uint8_t *in, size_t inlen, char *out, size_t outcap);

/* ------------------------------------------------------------ подпроцессы */

/* Запускает argv (без shell), собирает stdout в out (всегда NUL-терминирован).
 * Статус: >=0 — код выхода, -1 — ошибка запуска, -2 — таймаут (процесс убит).
 * timeout_s <= 0 — без таймаута. stderr тоже уходит в out (для диагностики). */
int ws_run(char *const argv[], char *out, size_t outcap, int timeout_s);

/* То же, но вывод не нужен (только статус). */
int ws_run_quiet(char *const argv[], int timeout_s);

#endif
