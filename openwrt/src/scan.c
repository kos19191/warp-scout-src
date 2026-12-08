/* scan.c — параллельный сканер: poll-цикл по до 64 сокетам. */
#include "scan.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "monocypher.h"
#include "wg.h"
#include "ws_util.h"

#define SCAN_MAX_SLOTS 256

typedef enum {
    SL_RESOLVE = 0,
    SL_SEND,   /* пора отправить инициацию (attempt) */
    SL_GAP,    /* пауза между инициациями */
    SL_WAIT,   /* ждём ответ до deadline */
    SL_DONE
} slot_state_t;

typedef struct {
    slot_state_t st;
    const ws_endpoint_t *ep;
    struct sockaddr_in dst;
    int fd;
    int attempt;
    int64_t next_send_at;
    int64_t deadline;
    int64_t t_sent;
    wg_initiation_t ini;
    int has_cookie;
    uint8_t cookie[WG_COOKIE_LEN];
    /* накопленный результат */
    int replies;
    int closed_seen;
    int error_seen;
    ws_verdict_t verdict;
    double rtt;
} slot_t;

const char *ws_verdict_name(ws_verdict_t v)
{
    switch (v) {
    case WS_VERDICT_HANDSHAKE_OK: return "handshake";
    case WS_VERDICT_COOKIE_REPLY: return "cookie";
    case WS_VERDICT_UDP_CLOSED: return "закрыт";
    case WS_VERDICT_UDP_SILENT: return "молчит";
    default: return "ошибка";
    }
}

static int slot_resolve(slot_t *s)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    char portbuf[8];
    snprintf(portbuf, sizeof portbuf, "%d", s->ep->port);
    int rc = getaddrinfo(s->ep->host, portbuf, &hints, &res);
    if (rc != 0 || !res) {
        s->error_seen = 1;
        s->verdict = WS_VERDICT_ERROR;
        s->st = SL_DONE;
        return -1;
    }
    memcpy(&s->dst, res->ai_addr, sizeof s->dst);
    freeaddrinfo(res);
    return 0;
}

static int slot_open_socket(slot_t *s)
{
    s->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s->fd < 0) {
        s->error_seen = 1;
        return -1;
    }
    int one = 1;
    setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    /* connect() обязателен: ICMP «port unreachable» приходит на connected-сокет
     * как ошибка чтения — единственный способ отличить закрытый порт от тишины. */
    if (connect(s->fd, (struct sockaddr *)&s->dst, sizeof s->dst) != 0) {
        if (errno == ECONNREFUSED) {
            s->closed_seen = 1;
            return -1;
        }
        /* прочие ошибки (сеть не готова) — продолжим попытками */
    }
    return 0;
}

static void slot_send_attempt(slot_t *s, const uint8_t priv[32],
                              const uint8_t pub[32], const uint8_t peer[32])
{
    if (s->fd < 0 && slot_open_socket(s) != 0) {
        s->verdict = s->closed_seen ? WS_VERDICT_UDP_CLOSED : WS_VERDICT_ERROR;
        s->st = SL_DONE;
        return;
    }
    uint32_t idx;
    ws_random(&idx, 4);
    if (s->has_cookie)
        wg_build_initiation(&s->ini, priv, pub, peer, idx, s->cookie);
    else
        wg_build_initiation(&s->ini, priv, pub, peer, idx, NULL);
    ssize_t n = send(s->fd, s->ini.packet, WG_INITIATION_LEN, 0);
    if (n != WG_INITIATION_LEN) {
        if (errno == ECONNREFUSED || errno == ENETUNREACH || errno == EHOSTUNREACH) {
            s->closed_seen = 1;
            s->verdict = WS_VERDICT_UDP_CLOSED;
            s->st = SL_DONE;
            return;
        }
        s->error_seen = 1;
        s->verdict = WS_VERDICT_ERROR;
        s->st = SL_DONE;
        return;
    }
    s->t_sent = ws_now_ms();
    s->deadline = s->t_sent + 0; /* заполнит вызывающий */
    s->st = SL_WAIT;
}

static void slot_on_data(slot_t *s, const uint8_t peer[32], int timeout_ms)
{
    uint8_t buf[2048];
    ssize_t n = recv(s->fd, buf, sizeof buf, 0);
    if (n < 0) {
        if (errno == ECONNREFUSED) {
            s->closed_seen = 1;
            /* закрытый порт не изменится от повторов — завершаем */
            s->verdict = WS_VERDICT_UDP_CLOSED;
            s->st = SL_DONE;
        }
        return; /* EAGAIN — просто ждём дальше */
    }
    wg_reply_t r = wg_consume_response(buf, (size_t)n, &s->ini, peer);
    if (r.kind == WG_REPLY_RESPONSE) {
        s->replies++;
        s->verdict = WS_VERDICT_HANDSHAKE_OK;
        s->rtt = (double)(ws_now_ms() - s->t_sent);
        s->st = SL_DONE;
        return;
    }
    if (r.kind == WG_REPLY_COOKIE && r.has_cookie && !s->has_cookie) {
        /* Сервер перегружен: повторяем с mac2 в пределах той же пробы. */
        memcpy(s->cookie, r.cookie, WG_COOKIE_LEN);
        s->has_cookie = 1;
        s->replies++;
        if (s->verdict > WS_VERDICT_COOKIE_REPLY || s->replies == 1)
            s->verdict = WS_VERDICT_COOKIE_REPLY;
        /* немедленный повтор той же инициации с cookie */
        uint32_t idx;
        ws_random(&idx, 4);
        wg_build_initiation(&s->ini, s->ini.st.local_static_priv,
                            s->ini.st.local_static_pub, peer, idx, s->cookie);
        send(s->fd, s->ini.packet, WG_INITIATION_LEN, 0);
        s->t_sent = ws_now_ms();
        s->deadline = s->t_sent + timeout_ms;
        return;
    }
    /* MALFORMED/MISMATCH — чужой пакет, продолжаем ждать до deadline */
}

static void slot_finish(slot_t *s)
{
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    if (s->st != SL_DONE) s->st = SL_DONE;
    if (s->verdict == WS_VERDICT_HANDSHAKE_OK || s->verdict == WS_VERDICT_COOKIE_REPLY)
        return;
    if (s->closed_seen) s->verdict = WS_VERDICT_UDP_CLOSED;
    else if (s->error_seen && !s->replies) s->verdict = WS_VERDICT_ERROR;
    else if (!s->replies) s->verdict = WS_VERDICT_UDP_SILENT;
    wg_wipe_initiation(&s->ini);
}

int ws_scan_run(const ws_endpoint_t *eps, int n,
                const uint8_t priv[32], const uint8_t peer_pub[32],
                int concurrency, int attempts, int timeout_ms, int between_ms,
                ws_scan_result_t *out,
                ws_scan_progress_fn cb, void *ud,
                volatile int *cancel)
{
    if (n <= 0) return 0;
    if (concurrency < 1) concurrency = 1;
    if (concurrency > SCAN_MAX_SLOTS) concurrency = SCAN_MAX_SLOTS;
    if (attempts < 1) attempts = 1;
    if (timeout_ms < 100) timeout_ms = 100;
    if (between_ms < 0) between_ms = 0;

    uint8_t pub[32];
    crypto_x25519_public_key(pub, priv);

    static slot_t slots[SCAN_MAX_SLOTS];
    memset(slots, 0, sizeof slots);
    for (int i = 0; i < SCAN_MAX_SLOTS; i++) slots[i].fd = -1;

    int next_ep = 0, done = 0;

    while (done < n) {
        if (cancel && *cancel) break;

        int64_t now = ws_now_ms();

        /* заполняем свободные слоты */
        for (int i = 0; i < concurrency && next_ep < n; i++) {
            if (slots[i].st == SL_DONE || slots[i].ep == NULL) {
                if (slots[i].ep != NULL && slots[i].st == SL_DONE) {
                    /* уже закрыт — обрабатывается ниже; не перетираем */
                }
                if (slots[i].ep == NULL) {
                    slot_t *s = &slots[i];
                    memset(s, 0, sizeof *s);
                    s->fd = -1;
                    s->ep = &eps[next_ep++];
                    s->st = SL_RESOLVE;
                    s->verdict = WS_VERDICT_UDP_SILENT;
                    s->rtt = -1;
                }
            }
        }

        /* времена: ближайшее событие */
        int64_t nearest = now + 1000;
        for (int i = 0; i < concurrency; i++) {
            slot_t *s = &slots[i];
            if (!s->ep || s->st == SL_DONE) continue;
            if (s->st == SL_RESOLVE) { nearest = now; break; }
            if (s->st == SL_SEND && s->next_send_at <= now) { nearest = now; break; }
            if (s->st == SL_GAP) {
                if (s->next_send_at <= now) { nearest = now; break; }
                if (s->next_send_at < nearest) nearest = s->next_send_at;
            }
            if (s->st == SL_WAIT) {
                if (s->deadline <= now) { nearest = now; break; }
                if (s->deadline < nearest) nearest = s->deadline;
            }
        }

        /* продвижение по времени + сбор poll-набора */
        struct pollfd pfds[SCAN_MAX_SLOTS];
        int slot_of_fd[SCAN_MAX_SLOTS];
        int np = 0;
        for (int i = 0; i < concurrency; i++) {
            slot_t *s = &slots[i];
            if (!s->ep || s->st == SL_DONE) continue;

            if (s->st == SL_RESOLVE) {
                if (slot_resolve(s) == 0) {
                    s->st = SL_SEND;
                    s->next_send_at = now;
                } else {
                    out[done].ep = *s->ep;
                    out[done].verdict = s->verdict;
                    out[done].rtt = -1;
                    out[done].replies = 0;
                    out[done].attempts = 0;
                    done++;
                    s->ep = NULL;
                    if (cb) cb(done, n, &out[done - 1], ud);
                    continue;
                }
            }
            if (s->st == SL_SEND && s->next_send_at <= now) {
                slot_send_attempt(s, priv, pub, peer_pub);
                if (s->st == SL_WAIT) s->deadline = s->t_sent + timeout_ms;
                if (s->st == SL_DONE) {
                    slot_finish(s);
                    out[done].ep = *s->ep;
                    out[done].verdict = s->verdict;
                    out[done].rtt = s->rtt;
                    out[done].replies = s->replies;
                    out[done].attempts = s->attempt + 1;
                    done++;
                    s->ep = NULL;
                    if (cb) cb(done, n, &out[done - 1], ud);
                    continue;
                }
            }
            if (s->st == SL_GAP && s->next_send_at <= now) {
                s->st = SL_SEND;
            }
            if (s->st == SL_WAIT && s->deadline <= now) {
                /* конец пробы */
                s->attempt++;
                if (s->attempt < attempts && !s->closed_seen) {
                    s->st = SL_GAP;
                    s->next_send_at = now + between_ms;
                    s->has_cookie = 0; /* новая инициация — новый cookie-цикл */
                } else {
                    slot_finish(s);
                    out[done].ep = *s->ep;
                    out[done].verdict = s->verdict;
                    out[done].rtt = s->rtt;
                    out[done].replies = s->replies;
                    out[done].attempts = s->attempt;
                    done++;
                    s->ep = NULL;
                    if (cb) cb(done, n, &out[done - 1], ud);
                    continue;
                }
            }
            if (s->st == SL_WAIT && s->fd >= 0) {
                pfds[np].fd = s->fd;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                slot_of_fd[np] = i;
                np++;
            }
        }

        if (done >= n) break;
        if (cancel && *cancel) break;

        /* если есть срочная работа — не спим */
        int64_t wait_ms = nearest - ws_now_ms();
        if (wait_ms < 0) wait_ms = 0;
        if (np == 0 && wait_ms == 0) continue; /* есть что делать сразу */
        if (np > 0) {
            int pr = poll(pfds, (nfds_t)np, (int)(wait_ms > 50 ? 50 : wait_ms));
            (void)pr;
            for (int k = 0; k < np; k++) {
                if (!(pfds[k].revents & (POLLIN | POLLERR | POLLHUP))) continue;
                slot_t *s = &slots[slot_of_fd[k]];
                if (!s->ep || s->st != SL_WAIT) continue;
                slot_on_data(s, peer_pub, timeout_ms);
                if (s->st == SL_DONE) {
                    slot_finish(s);
                    out[done].ep = *s->ep;
                    out[done].verdict = s->verdict;
                    out[done].rtt = s->rtt;
                    out[done].replies = s->replies;
                    out[done].attempts = s->attempt + 1;
                    done++;
                    s->ep = NULL;
                    if (cb) cb(done, n, &out[done - 1], ud);
                }
            }
        } else if (wait_ms > 0) {
            struct timespec ts = { wait_ms / 1000, (wait_ms % 1000) * 1000000 };
            nanosleep(&ts, NULL);
        }
    }

    /* дочистка: незакрытые слоты */
    for (int i = 0; i < concurrency; i++) {
        if (slots[i].ep) {
            slot_finish(&slots[i]);
            if (done < n) {
                out[done].ep = *slots[i].ep;
                out[done].verdict = slots[i].verdict;
                out[done].rtt = slots[i].rtt;
                out[done].replies = slots[i].replies;
                out[done].attempts = slots[i].attempt;
                done++;
            }
            slots[i].ep = NULL;
        }
    }
    return done;
}

static int cmp_result(const void *a, const void *b)
{
    const ws_scan_result_t *x = a, *y = b;
    int xa = (x->verdict == WS_VERDICT_HANDSHAKE_OK) ? 0
           : (x->verdict == WS_VERDICT_COOKIE_REPLY) ? 1 : 2;
    int ya = (y->verdict == WS_VERDICT_HANDSHAKE_OK) ? 0
           : (y->verdict == WS_VERDICT_COOKIE_REPLY) ? 1 : 2;
    if (xa != ya) return xa - ya;
    if (xa < 2) {
        if (x->rtt != y->rtt) return x->rtt < y->rtt ? -1 : 1;
        return 0;
    }
    return (int)x->verdict - (int)y->verdict;
}

void ws_scan_sort(ws_scan_result_t *r, int n)
{
    qsort(r, (size_t)n, sizeof *r, cmp_result);
}
