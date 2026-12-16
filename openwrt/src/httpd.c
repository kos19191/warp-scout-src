/* httpd.c — минимальный HTTP/1.1 сервер панели (одна страница + JSON API). */
#include "httpd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cfg.h"
#include "json.h"
#include "state.h"
#include "ws_util.h"
#include "www.h"

#define MAX_CLIENTS 8
#define REQ_MAX 16384

typedef struct {
    int fd;
    char req[REQ_MAX];
    size_t req_len;
    int req_done;
    char *resp;        /* malloc-буфер ответа */
    size_t resp_len, resp_off;
} client_t;

static client_t g_clients[MAX_CLIENTS];
static int g_listen = -1;

/* ------------------------------------------------------------ ответы */

static void send_str(client_t *c, int code, const char *status,
                     const char *ctype, const char *body, size_t blen)
{
    char head[256];
    int hl = snprintf(head, sizeof head,
                      "HTTP/1.1 %d %s\r\nContent-Type: %s\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n"
                      "Cache-Control: no-store\r\n\r\n",
                      code, status, ctype, blen);
    size_t total = (size_t)hl + blen;
    c->resp = malloc(total);
    if (!c->resp) { close(c->fd); c->fd = -1; return; }
    memcpy(c->resp, head, (size_t)hl);
    memcpy(c->resp + hl, body, blen);
    c->resp_len = total;
    c->resp_off = 0;
}

static void send_json(client_t *c, int code, const char *status, const char *json)
{
    send_str(c, code, status, "application/json; charset=utf-8",
             json, strlen(json));
}

static void send_err(client_t *c, int code, const char *msg)
{
    char b[256];
    snprintf(b, sizeof b, "{\"error\":\"%s\"}", msg);
    send_json(c, code, code == 401 ? "Unauthorized" : "Error", b);
}

/* ------------------------------------------------------------ API */

static int authorized(const char *req)
{
    const char *tok = ws_cfg_get("panel_token", "");
    if (!tok[0]) return 1;
    char pat[128];
    snprintf(pat, sizeof pat, "X-Token: %s", tok);
    if (strcasestr(req, pat)) return 1;
    snprintf(pat, sizeof pat, "token=%s", tok);
    if (strstr(req, pat)) return 1;
    return 0;
}

static void api_status(client_t *c)
{
    char buf[4096];
    jbuf_t j;
    jb_init(&j, buf, sizeof buf);
    pthread_mutex_lock(&g_st.mu);
    jb_str(&j, "state", ws_state_name(g_st.st));
    jb_int(&j, "state_code", g_st.st);
    jb_str(&j, "detail", g_st.detail);
    jb_bool(&j, "dry_run", g_st.dry_run);
    jb_str(&j, "endpoint", g_st.endpoint);
    time_t now = time(NULL);
    jb_int(&j, "handshake_age",
           g_st.handshake_at ? (long long)(now - g_st.handshake_at) : -1);
    jb_int(&j, "rx", (long long)g_st.rx);
    jb_int(&j, "tx", (long long)g_st.tx);
    jb_int(&j, "scan_done", g_st.scan_done);
    jb_int(&j, "scan_total", g_st.scan_total);
    jb_int(&j, "scan_found", g_st.scan_found);
    jb_bool(&j, "scan_running", g_st.scan_running);
    jb_bool(&j, "checks_running", g_st.checks_running);
    jb_int(&j, "checked_at", (long long)g_st.checked_at);
    jb_str(&j, "exit_ip", g_st.exit_ip);
    jb_str(&j, "region", g_st.region);
    jb_int(&j, "warp_on", g_st.warp_on);
    jb_int(&j, "retry_at", (long long)g_st.retry_at);
    jb_open_arr(&j);
    for (int i = 0; i < g_st.n_checks; i++) {
        jb_open_obj(&j);
        jb_str(&j, "name", g_st.checks[i].name);
        jb_int(&j, "ok", g_st.checks[i].ok);
        jb_int(&j, "ms", g_st.checks[i].ms);
        jb_close_obj(&j);
    }
    jb_close_arr(&j);
    pthread_mutex_unlock(&g_st.mu);
    jb_close_obj(&j);
    send_json(c, 200, "OK", buf);
}

static void api_log(client_t *c, int n)
{
    char *buf = malloc((size_t)n * (WS_JOURNAL_WIDTH + 8) + 16);
    if (!buf) { send_err(c, 500, "память"); return; }
    ws_journal_json(buf, (size_t)n * (WS_JOURNAL_WIDTH + 8) + 16, n);
    send_json(c, 200, "OK", buf);
    free(buf);
}

/* Задачи из main.c (цикл worker-потока). */
void ws_job_scan(void);
void ws_job_connect(void);
void ws_job_disconnect(void);
void ws_job_checks(void);

static void handle_request(client_t *c)
{
    char method[8] = "", path[128] = "";
    sscanf(c->req, "%7s %127s", method, path);

    /* CORS не нужен — всё своё; но preflight на всякий */
    if (strcmp(method, "OPTIONS") == 0) {
        send_str(c, 204, "No Content", "text/plain", "", 0);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        send_str(c, 200, "OK", "text/html; charset=utf-8",
                 WS_WWW_INDEX, strlen(WS_WWW_INDEX));
        return;
    }

    if (strncmp(path, "/api/", 5) != 0) {
        send_err(c, 404, "нет такого");
        return;
    }
    if (!authorized(c->req)) {
        send_err(c, 401, "нужен токен");
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
        api_status(c);
        return;
    }
    if (strcmp(method, "GET") == 0 && strncmp(path, "/api/log", 8) == 0) {
        int n = 80;
        const char *q = strstr(path, "n=");
        if (q) n = atoi(q + 2);
        if (n < 1) n = 1;
        if (n > 400) n = 400;
        api_log(c, n);
        return;
    }
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/config") == 0) {
        char buf[4096];
        ws_cfg_json(buf, sizeof buf);
        send_json(c, 200, "OK", buf);
        return;
    }

    if (strcmp(method, "POST") == 0) {
        /* тело запроса */
        char *body = strstr(c->req, "\r\n\r\n");
        body = body ? body + 4 : "";

        if (strcmp(path, "/api/scan") == 0) { ws_job_scan(); send_json(c, 200, "OK", "{\"ok\":1}"); return; }
        if (strcmp(path, "/api/connect") == 0) { ws_job_connect(); send_json(c, 200, "OK", "{\"ok\":1}"); return; }
        if (strcmp(path, "/api/disconnect") == 0) { ws_job_disconnect(); send_json(c, 200, "OK", "{\"ok\":1}"); return; }
        if (strcmp(path, "/api/check") == 0) { ws_job_checks(); send_json(c, 200, "OK", "{\"ok\":1}"); return; }
        if (strcmp(path, "/api/config") == 0) {
            /* принимаем плоский JSON со строковыми значениями опций */
            int applied = 0;
            for (int i = 0; WS_CFG_EDITABLE[i]; i++) {
                const char *k = WS_CFG_EDITABLE[i];
                if (strcmp(k, "private_key") == 0 || strcmp(k, "panel_token") == 0)
                    continue; /* секреты — отдельно, через «задать/сбросить» */
                char v[WS_VAL_MAX];
                if (jget_str(body, k, v, sizeof v)) {
                    ws_cfg_set(k, v);
                    applied++;
                }
            }
            /* panel_token: только если явно передан непустой или "<reset>" */
            char v[WS_VAL_MAX];
            if (jget_str(body, "panel_token", v, sizeof v)) {
                if (strcmp(v, "<reset>") == 0) ws_cfg_set("panel_token", "");
                else if (v[0] && strcmp(v, "<set>") != 0) {
                    ws_cfg_set("panel_token", v);
                    applied++;
                }
            }
            if (ws_cfg_save() == 0) {
                wlog("настройки сохранены (%d опций)", applied);
                send_json(c, 200, "OK", "{\"ok\":1}");
            } else {
                send_err(c, 500, "не сохранилось");
            }
            return;
        }
    }
    send_err(c, 404, "нет такого");
}

/* ------------------------------------------------------------ цикл */

int ws_httpd_start(int *listen_fd, char *err, size_t errcap)
{
    const char *bind_addr = ws_cfg_get("panel_bind", "127.0.0.1");
    int port = (int)ws_cfg_get_int("panel_port", 8088);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) { snprintf(err, errcap, "socket: %s", strerror(errno)); return -1; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1) {
        close(s);
        snprintf(err, errcap, "panel_bind: %s", bind_addr);
        return -1;
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(s);
        snprintf(err, errcap, "bind %s:%d: %s", bind_addr, port, strerror(errno));
        return -1;
    }
    if (listen(s, 8) != 0) {
        close(s);
        snprintf(err, errcap, "listen: %s", strerror(errno));
        return -1;
    }
    fcntl(s, F_SETFL, O_NONBLOCK);
    g_listen = s;
    *listen_fd = s;
    if (strcmp(bind_addr, "127.0.0.1") == 0)
        wlog("панель: LuCI → Сервисы → WilyScout (localhost %d)", port);
    else
        wlog("панель: http://%s:%d/", bind_addr, port);
    return 0;
}

void ws_httpd_accept(void)
{
    for (;;) {
        int fd = accept(g_listen, NULL, NULL);
        if (fd < 0) break;
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (g_clients[i].fd < 0) { slot = i; break; }
        if (slot < 0) { close(fd); continue; }
        fcntl(fd, F_SETFL, O_NONBLOCK);
        client_t *c = &g_clients[slot];
        memset(c, 0, sizeof *c);
        c->fd = fd;
    }
}

static void client_close(client_t *c)
{
    if (c->fd >= 0) close(c->fd);
    free(c->resp);
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

int ws_httpd_client_event(int fd, int revents)
{
    client_t *c = NULL;
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].fd == fd) { c = &g_clients[i]; break; }
    if (!c) return 1;

    if (c->resp && (revents & (POLLOUT | POLLERR | POLLHUP))) {
        /* досылка ответа */
        ssize_t n = send(c->fd, c->resp + c->resp_off,
                         c->resp_len - c->resp_off, MSG_NOSIGNAL);
        if (n > 0) c->resp_off += (size_t)n;
        if (c->resp_off >= c->resp_len) client_close(c);
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) client_close(c);
        return c->fd < 0;
    }
    if (!(revents & (POLLIN | POLLERR | POLLHUP))) return 0;

    ssize_t n = recv(c->fd, c->req + c->req_len, REQ_MAX - 1 - c->req_len, 0);
    if (n <= 0) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        client_close(c);
        return 1;
    }
    c->req_len += (size_t)n;
    c->req[c->req_len] = 0;

    char *hdr_end = strstr(c->req, "\r\n\r\n");
    if (!hdr_end) {
        if (c->req_len >= REQ_MAX - 1) { client_close(c); return 1; }
        return 0;
    }
    /* дождаться тела по Content-Length */
    long cl = 0;
    char *clp = strcasestr(c->req, "Content-Length:");
    if (clp) cl = strtol(clp + 15, NULL, 10);
    size_t body_len = c->req_len - (size_t)(hdr_end + 4 - c->req);
    if ((long)body_len < cl) {
        if (c->req_len >= REQ_MAX - 1) { client_close(c); return 1; }
        return 0;
    }
    handle_request(c);
    if (c->fd >= 0 && c->resp) {
        /* попытка отправить сразу */
        ssize_t w = send(c->fd, c->resp, c->resp_len, MSG_NOSIGNAL);
        if (w > 0) c->resp_off = (size_t)w;
        if (c->resp_off >= c->resp_len) client_close(c);
        else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) client_close(c);
    } else if (c->fd >= 0) {
        client_close(c);
    }
    return c->fd < 0;
}

int ws_httpd_client_fds(int *in_fds, int max_in, int *out_fds, int max_out)
{
    int ni = 0, no = 0;
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (g_clients[i].fd < 0) continue;
        if (g_clients[i].resp) {
            if (no < max_out) out_fds[no++] = g_clients[i].fd;
        } else {
            if (ni < max_in) in_fds[ni++] = g_clients[i].fd;
        }
    }
    return ni + no;
}

void ws_httpd_stop(void)
{
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].fd >= 0) client_close(&g_clients[i]);
    if (g_listen >= 0) close(g_listen);
    g_listen = -1;
}
