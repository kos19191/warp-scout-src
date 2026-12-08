/* httpd.h — встроенная веб-панель и JSON API. */
#ifndef WS_HTTPD_H
#define WS_HTTPD_H

#include <stddef.h>

/* Запускает слушающий сокет (неблокирующий). fd для poll() возвращает через *listen_fd. */
int ws_httpd_start(int *listen_fd, char *err, size_t errcap);

/* Обрабатывает готовность слушающего сокета (accept). */
void ws_httpd_accept(void);

/* Обрабатывает событие клиентского fd (revents из poll). Возвращает 1, если
 * соединение закрыто и fd надо убрать из poll-набора. */
int ws_httpd_client_event(int fd, int revents);

/* Разделяет клиентов: in_fds — ждём чтения (POLLIN), out_fds — ждём досылки
 * ответа (POLLOUT). Возвращает суммарное число. */
int ws_httpd_client_fds(int *in_fds, int max_in, int *out_fds, int max_out);

/* Полная остановка. */
void ws_httpd_stop(void);

#endif
