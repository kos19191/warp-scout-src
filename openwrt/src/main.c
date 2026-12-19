/* main.c — wilyscoutd: веб-панель, сканер, туннель, failover.
 *
 * Архитектура: главный поток = httpd + таймеры + watchdog (1 c), worker-поток
 * = очередь задач (скан/подключение/проверки/отключение). Скан poll-driven —
 * блокирует только worker. */
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cfg.h"
#include "checks.h"
#include "httpd.h"
#include "json.h"
#include "keys.h"
#include "pool.h"
#include "scan.h"
#include "state.h"
#include "tunnel.h"
#include "ws_util.h"

typedef enum {
    JOB_NONE = 0, JOB_SCAN, JOB_CONNECT, JOB_DISCONNECT, JOB_CHECKS, JOB_QUIT
} job_t;

static job_t g_queue[8];
static int g_qh = 0, g_qt = 0;
static pthread_mutex_t g_qmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_qcv = PTHREAD_COND_INITIALIZER;
static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) { (void)sig; g_stop = 1; }

/* ------------------------------------------------------- очередь задач */

static void push_job(job_t j)
{
    pthread_mutex_lock(&g_qmu);
    int next = (g_qt + 1) % (int)(sizeof g_queue / sizeof g_queue[0]);
    if (next != g_qh) { /* не полон */
        g_queue[g_qt] = j;
        g_qt = next;
        pthread_cond_signal(&g_qcv);
    }
    pthread_mutex_unlock(&g_qmu);
}

static job_t pop_job(void)
{
    pthread_mutex_lock(&g_qmu);
    while (g_qh == g_qt && !g_stop)
        pthread_cond_wait(&g_qcv, &g_qmu);
    if (g_qh == g_qt) { /* гасим по stop */
        pthread_mutex_unlock(&g_qmu);
        return JOB_QUIT;
    }
    job_t j = g_queue[g_qh];
    g_qh = (g_qh + 1) % (int)(sizeof g_queue / sizeof g_queue[0]);
    pthread_mutex_unlock(&g_qmu);
    return j;
}

/* API для httpd */
void ws_job_scan(void) { push_job(JOB_SCAN); }
void ws_job_connect(void)
{
    /* Кнопка «Подключить» из панели — это и есть включение: раньше
     * do_connect() падал на enabled=0 и пользователь видел бесконечное
     * «коннект отключён в настройках». Отключение ставит enabled=0,
     * следующее нажатие снова включает. */
    if (!ws_cfg_get_int("enabled", 1)) {
        ws_cfg_set("enabled", "1");
        ws_cfg_save();
        wlog("enabled=0 → включаю по запросу из панели");
    }
    push_job(JOB_CONNECT);
}
void ws_job_disconnect(void) { push_job(JOB_DISCONNECT); }
void ws_job_checks(void) { push_job(JOB_CHECKS); }

/* ------------------------------------------------------------ скан */

static void on_progress(int done, int total,
                        const ws_scan_result_t *r, void *ud)
{
    (void)ud;
    pthread_mutex_lock(&g_st.mu);
    g_st.scan_done = done;
    g_st.scan_total = total;
    if (r && (r->verdict == WS_VERDICT_HANDSHAKE_OK ||
              r->verdict == WS_VERDICT_COOKIE_REPLY))
        g_st.scan_found++;
    int found = g_st.scan_found;
    pthread_mutex_unlock(&g_st.mu);

    if (!r) return;
    /* В журнал попадают только ИНТЕРЕСНЫЕ результаты: живые точки,
     * закрытые порты и ошибки. «Молчит» (99,9% пула) не пишем —
     * иначе7000+ строк вытесняют из буфера диагностику скана
     * (сеть/ключи/peer), которая печатается в начале. */
    if (r->verdict == WS_VERDICT_HANDSHAKE_OK ||
        r->verdict == WS_VERDICT_COOKIE_REPLY ||
        r->verdict == WS_VERDICT_UDP_CLOSED ||
        r->verdict == WS_VERDICT_ERROR) {
        if (r->rtt >= 0)
            wlog("  %s:%u → %s (%.0f мс)", r->ep.host, r->ep.port,
                 ws_verdict_name(r->verdict), r->rtt);
        else
            wlog("  %s:%u → %s", r->ep.host, r->ep.port,
                 ws_verdict_name(r->verdict));
    } else if (done % 500 == 0 || done == total) {
        wlog("  скан: %d/%d, живых: %d", done, total, found);
    }
}

static void build_pool(ws_endpoint_t **eps_out, int *n_out)
{
    const char *mode = ws_cfg_get("pool_mode", "stratified");
    long count = ws_cfg_get_int("scan_count", 120);
    if (count < 1) count = 1;
    if (count > 4000) count = 4000;

    ws_pool_spec_t spec;
    memset(&spec, 0, sizeof spec);
    spec.seed = 20261119;
    spec.samples_per_key = 2;
    spec.max_endpoints = (int)count;
    spec.explicit_list = ws_cfg_get("endpoints", "");

    int is_full = 0;
    if (strcmp(mode, "explicit") == 0) {
        spec.mode = WS_POOL_EXPLICIT;
    } else if (strcmp(mode, "full") == 0) {
        spec.mode = WS_POOL_FULL;
        spec.max_endpoints = 8000;
        is_full = 1;
    } else {
        spec.mode = WS_POOL_STRATIFIED;
    }

    int cap = is_full ? 8000 : (int)count;
    ws_endpoint_t *eps = calloc((size_t)cap + 8, sizeof *eps);
    int n = ws_pool_build(&spec, eps, cap);
    if (n == 0 && spec.mode == WS_POOL_EXPLICIT) {
        wlog("свой список пуст — включаю stratified");
        spec.mode = WS_POOL_STRATIFIED;
        n = ws_pool_build(&spec, eps, cap);
    }
    if (is_full) wlog("полный перебор: %d точек", n);
    *eps_out = eps;
    *n_out = n;
}

/* Быстрая TCP-проба: есть ли вообще интернет (engage:443 = MASQUE-порт).
 * Пишется в журнал перед сканом, чтобы отличить «сеть не работает»
 * от «UDP блокируется провайдером». */
static void probe_network(void)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("engage.cloudflareclient.com", "443", &hints, &res) != 0 || !res) {
        wlog("сеть: DNS engage.cloudflareclient.com не разрешился");
        return;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) { freeaddrinfo(res); return; }
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc == 0) { wlog("сеть: TCP engage:443 — ок"); close(fd); return; }
    if (errno != EINPROGRESS) {
        wlog("сеть: TCP engage:443 — %s", strerror(errno));
        close(fd);
        return;
    }
    struct pollfd p;
    p.fd = fd; p.events = POLLOUT; p.revents = 0;
    if (poll(&p, 1, 700) <= 0) {
        wlog("сеть: TCP engage:443 — таймаут (нет интернета?)");
        close(fd);
        return;
    }
    int err = 0;
    socklen_t l = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
    close(fd);
    if (err == 0) wlog("сеть: TCP engage:443 — ок");
    else wlog("сеть: TCP engage:443 — недоступен: %s", strerror(err));
}

static void do_scan(void)
{
    probe_network();

    /* для инициаций нужны свои приватный ключ и публичный ключ сервера */
    ws_account_t acc;
    char err[256];
    if (ws_keys_load(&acc, err, sizeof err) != 0) {
        wlog("скан невозможен: нет ключей (%s)", err);
        pthread_mutex_lock(&g_st.mu);
        g_st.scan_running = 0;
        if (g_st.st == WS_ST_SCANNING) g_st.st = WS_ST_IDLE;
        pthread_mutex_unlock(&g_st.mu);
        return;
    }

    /* Диагностика «все точки молчат»: откуда ключ и совпадает ли публичный
     * ключ пира с Cloudflare — иначе сервер молча отбросит инициацию. */
    wlog("ключи для скана: %s", err);
    {
        char hex[65];
        for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", acc.peer[i]);
        hex[64] = 0;
        wlog("peer: %s", hex);
        uint8_t cf[32];
        if (ws_b64decode(WS_WARP_PEER_PUBLIC, cf, 32) == 32 &&
            memcmp(acc.peer, cf, 32) != 0)
            wlog("ВНИМАНИЕ: ключ пира не из Cloudflare — инициации в пул "
                 "Cloudflare будут отброшены молча");
    }

    pthread_mutex_lock(&g_st.mu);
    if (g_st.scan_running) {
        pthread_mutex_unlock(&g_st.mu);
        return;
    }
    g_st.scan_running = 1;
    g_st.scan_done = 0;
    g_st.scan_found = 0;
    g_st.st = WS_ST_SCANNING;
    int tunnel_up = g_st.applied;
    snprintf(g_st.detail, sizeof g_st.detail, "подбор точек…");
    pthread_mutex_unlock(&g_st.mu);
    if (tunnel_up)
        wlog("внимание: туннель активен — скан идёт по его маршрутам, "
             "при живых:0 отключите туннель и повторите");

    ws_endpoint_t *eps = NULL;
    int n = 0;
    build_pool(&eps, &n);
    int attempts = (int)ws_cfg_get_int("scan_attempts", 4);
    int timeout = (int)ws_cfg_get_int("scan_timeout", 1200);
    int concurrency = (int)ws_cfg_get_int("scan_concurrency", 64);
    if (attempts < 1) attempts = 1;
    if (timeout < 200) timeout = 200;
    if (concurrency < 1) concurrency = 1;
    if (concurrency > 256) concurrency = 256;
    wlog("скан: %d точек, timeout=%d мс, попыток=%d, параллельно=%d",
         n, timeout, attempts, concurrency);

    pthread_mutex_lock(&g_st.mu);
    g_st.scan_total = n;
    pthread_mutex_unlock(&g_st.mu);

    ws_scan_result_t *res = calloc((size_t)n + 1, sizeof *res);
    ws_scan_run(eps, n, acc.priv, acc.peer, concurrency, attempts,
                timeout, 60, res, on_progress, NULL, NULL);
    ws_scan_sort(res, n);

    int alive = 0;
    for (int i = 0; i < n; i++)
        if (res[i].verdict == WS_VERDICT_HANDSHAKE_OK ||
            res[i].verdict == WS_VERDICT_COOKIE_REPLY) alive++;

    pthread_mutex_lock(&g_st.mu);
    g_st.scan_running = 0;
    g_st.n_shortlist = 0;
    for (int i = 0; i < n && g_st.n_shortlist < WS_MAX_SHORTLIST; i++) {
        if (res[i].verdict != WS_VERDICT_HANDSHAKE_OK &&
            res[i].verdict != WS_VERDICT_COOKIE_REPLY) break;
        g_st.shortlist[g_st.n_shortlist++] = res[i].ep;
    }
    if (g_st.st == WS_ST_SCANNING)
        g_st.st = WS_ST_IDLE;
    snprintf(g_st.detail, sizeof g_st.detail,
             "подбор: %d живых из %d", alive, n);
    pthread_mutex_unlock(&g_st.mu);

    for (int i = 0; i < g_st.n_shortlist && i < 3; i++)
        wlog("кандидат %d: %s:%u", i + 1, res[i].ep.host, res[i].ep.port);
    wlog("подбор завершён: живых %d/%d", alive, n);
    if (alive == 0)
        wlog("ни одна точка не ответила. Если WARP работает на ПК — "
             "провайдер может блокировать UDP к WARP: сравните "
             "(warp-cli tunnel protocol set wireguard) и нажмите «Проверки»");

    free(res);
    free(eps);
}

/* ------------------------------------------------------------ коннект */

static int try_endpoint(const ws_account_t *acc, const char *epstr)
{
    char err[200];
    pthread_mutex_lock(&g_st.mu);
    g_st.st = WS_ST_CONNECTING;
    snprintf(g_st.detail, sizeof g_st.detail, "пробуем %s…", epstr);
    pthread_mutex_unlock(&g_st.mu);
    wlog("подключение к %s", epstr);

    if (ws_tunnel_up(epstr, acc, err, sizeof err) != 0) {
        wlog("не поднялся: %s", err);
        return -1;
    }
    wlog("ждём handshake (до 15 с)…");
    if (ws_tunnel_wait_handshake(15) != 0) {
        wlog("handshake не пришёл — пробуем следующую точку");
        ws_tunnel_down(); /* не оставляем полутуннель: маршруты/DNS ещё не применялись */
        return -1;
    }
    ws_tunnel_activate(); /* handshake есть — теперь перехватываем трафик */
    return 0;
}

static void do_connect(void)
{
    long en = ws_cfg_get_int("enabled", 1);
    if (!en) {
        wlog("коннект отключён в настройках (enabled=0)");
        return;
    }

    ws_account_t acc;
    char err[256];
    if (ws_keys_load(&acc, err, sizeof err) != 0) {
        pthread_mutex_lock(&g_st.mu);
        g_st.st = WS_ST_ERROR;
        snprintf(g_st.detail, sizeof g_st.detail, "ключи: %s", err);
        pthread_mutex_unlock(&g_st.mu);
        wlog("ключи недоступны: %s", err);
        return;
    }
    wlog("ключи: %s (%s)", acc.source, acc.ipv4);

    /* кандидаты: прошлая удачная точка, затем shortlist из скана */
    char cands[WS_MAX_SHORTLIST + 4][80];
    int nc = 0;
    const char *last = ws_cfg_get("last_endpoint", "");
    if (last[0]) snprintf(cands[nc++], 80, "%s", last);
    /* дефолтная точка из регистрации + engage, как у десктопного клиента */
    if (acc.endpoint[0]) snprintf(cands[nc++], 80, "%s", acc.endpoint);
    snprintf(cands[nc++], 80, "engage.cloudflareclient.com:2408");

    pthread_mutex_lock(&g_st.mu);
    for (int i = 0; i < g_st.n_shortlist && nc < WS_MAX_SHORTLIST + 4; i++) {
        snprintf(cands[nc++], 80, "%s:%u",
                 g_st.shortlist[i].host, g_st.shortlist[i].port);
    }
    pthread_mutex_unlock(&g_st.mu);

    /* Волна 1 — быстрые кандидаты (прошлый, дефолтный, engage), как их
     * использует десктопный клиент. Волна 2 — свежий скан и живые точки. */
    int max_try = nc < 6 ? nc : 6;
    for (int wave = 0; wave < 2; wave++) {
        if (wave == 1) {
            wlog("быстрые точки не ответили — сканирую");
            do_scan();
            pthread_mutex_lock(&g_st.mu);
            nc = 0;
            for (int i = 0; i < g_st.n_shortlist && nc < WS_MAX_SHORTLIST + 4; i++)
                snprintf(cands[nc++], 80, "%s:%u",
                         g_st.shortlist[i].host, g_st.shortlist[i].port);
            pthread_mutex_unlock(&g_st.mu);
            max_try = nc < 6 ? nc : 6;
            if (max_try == 0) break;
        }
        for (int i = 0; i < max_try; i++) {
            if (g_stop) return;
            if (try_endpoint(&acc, cands[i]) == 0) {
                pthread_mutex_lock(&g_st.mu);
                g_st.st = WS_ST_CONNECTED;
                g_st.applied = 1;
                g_st.handshake_at = time(NULL);
                snprintf(g_st.endpoint, sizeof g_st.endpoint, "%s", cands[i]);
                snprintf(g_st.detail, sizeof g_st.detail, "подключено: %s", cands[i]);
                pthread_mutex_unlock(&g_st.mu);
                ws_cfg_set("last_endpoint", cands[i]);
                ws_cfg_set("enabled", "1");
                ws_cfg_save();
                wlog("ПОДКЛЮЧЕНО: %s", cands[i]);
                push_job(JOB_CHECKS);
                return;
            }
        }
    }

    /* все пробованные молчат — сбрасываем кандидатов, чтобы следующая
     * попытка после паузы сделала свежий скан */
    ws_tunnel_down(); /* страховка: сеть должна быть чистой для скана */
    ws_cfg_set("last_endpoint", "");
    ws_cfg_save();
    pthread_mutex_lock(&g_st.mu);
    g_st.st = WS_ST_BACKOFF;
    g_st.retry_at = time(NULL) + 300;
    g_st.n_shortlist = 0;
    snprintf(g_st.detail, sizeof g_st.detail,
             "точки не отвечают — повтор через 5 мин");
    pthread_mutex_unlock(&g_st.mu);
    wlog("%d точек не отвечают — пауза 5 минут", max_try);
}

static void do_disconnect(void)
{
    if (g_st.applied || g_st.st == WS_ST_CONNECTED) {
        ws_tunnel_down();
    }
    pthread_mutex_lock(&g_st.mu);
    g_st.applied = 0;
    g_st.st = WS_ST_IDLE;
    g_st.handshake_at = 0;
    g_st.rx = g_st.tx = 0;
    g_st.endpoint[0] = 0;
    snprintf(g_st.detail, sizeof g_st.detail, "отключено");
    pthread_mutex_unlock(&g_st.mu);
    ws_cfg_set("enabled", "0");
    ws_cfg_save();
    wlog("отключено");
}

static void do_checks(void)
{
    pthread_mutex_lock(&g_st.mu);
    if (g_st.checks_running) {
        pthread_mutex_unlock(&g_st.mu);
        return;
    }
    g_st.checks_running = 1;
    pthread_mutex_unlock(&g_st.mu);

    wlog("проверка связи…");
    ws_check_t checks[WS_MAX_CHECKS];
    char ip[46], region[16];
    int warp = -1;
    int n = ws_checks_run(checks, WS_MAX_CHECKS,
                          ip, sizeof ip, region, sizeof region, &warp);
    pthread_mutex_lock(&g_st.mu);
    g_st.n_checks = n;
    memcpy(g_st.checks, checks, sizeof(checks[0]) * (size_t)n);
    snprintf(g_st.exit_ip, sizeof g_st.exit_ip, "%s", ip);
    snprintf(g_st.region, sizeof g_st.region, "%s", region);
    g_st.warp_on = warp;
    g_st.checked_at = time(NULL);
    g_st.checks_running = 0;
    pthread_mutex_unlock(&g_st.mu);

    int ok = 0;
    for (int i = 0; i < n; i++) if (checks[i].ok == 1) ok++;
    wlog("проверка: %d/%d, warp=%s, ip=%s", ok, n,
         warp == 1 ? "on" : warp == 0 ? "off" : "?", ip[0] ? ip : "?");
}

/* ------------------------------------------------------------ worker */

static void *worker(void *ud)
{
    (void)ud;
    for (;;) {
        job_t j = pop_job();
        switch (j) {
        case JOB_SCAN: do_scan(); break;
        case JOB_CONNECT: do_connect(); break;
        case JOB_DISCONNECT: do_disconnect(); break;
        case JOB_CHECKS: do_checks(); break;
        case JOB_QUIT:
            if (g_st.applied) ws_tunnel_down();
            return NULL;
        default: break;
        }
        if (g_stop) {
            /* глушим остаток очереди, но отключение выполняем */
            continue;
        }
    }
}

/* ------------------------------------------------------------ watchdog */

static void watchdog(void)
{
    pthread_mutex_lock(&g_st.mu);
    ws_state_t st = g_st.st;
    int applied = g_st.applied;
    time_t retry_at = g_st.retry_at;
    pthread_mutex_unlock(&g_st.mu);

    if (st == WS_ST_BACKOFF && retry_at && time(NULL) >= retry_at) {
        wlog("пауза истекла — повторное подключение");
        push_job(JOB_CONNECT);
        return;
    }
    if (st != WS_ST_CONNECTED || !applied) return;
    if (ws_cfg_get_bool("dry_run", 0)) return;

    static int tick = 0;
    tick++;
    if (tick % 5 == 0) {
        int age = ws_tunnel_handshake_age();
        if (age < 0) {
            wlog("wg показывает нет handshake — переподнимаюсь");
            push_job(JOB_CONNECT);
            return;
        }
        pthread_mutex_lock(&g_st.mu);
        g_st.handshake_at = time(NULL) - age;
        pthread_mutex_unlock(&g_st.mu);
        if (age > 240) {
            wlog("handshake старше %d с — переотправляю", age);
            ws_tunnel_rehandshake();
        } else if (age > 420) {
            wlog("handshake старше 420 с — failover на другую точку");
            push_job(JOB_CONNECT);
        }
    }
    if (tick % 15 == 0) {
        unsigned long long rx, tx;
        ws_tunnel_stats(&rx, &tx);
        pthread_mutex_lock(&g_st.mu);
        g_st.rx = rx;
        g_st.tx = tx;
        pthread_mutex_unlock(&g_st.mu);
    }
}

/* ------------------------------------------------------------ main */

static void usage(void)
{
    fprintf(stderr,
        "wilyscoutd — демон WilyScout для OpenWrt\n"
        "  -c <path>   конфиг UCI (по умолчанию /etc/config/wilyscout)\n"
        "  -f          foreground (для procd и отладки)\n"
        "  -s          не поднимать туннель автоматически\n"
        "  -v          версия\n");
}

int main(int argc, char **argv)
{
    const char *cfg_path = "/etc/config/wilyscout";
    int foreground = 0, no_auto = 0;
    int opt;
    while ((opt = getopt(argc, argv, "c:fsvh")) != -1) {
        switch (opt) {
        case 'c': cfg_path = optarg; break;
        case 'f': foreground = 1; break;
        case 's': no_auto = 1; break;
        case 'v': printf("wilyscoutd 0.1.0\n"); return 0;
        default: usage(); return 1;
        }
    }

    if (!foreground && daemon(0, 0) != 0) {
        perror("daemon");
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = { .sa_handler = on_sig };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    if (ws_cfg_load(cfg_path) != 0) {
        fprintf(stderr, "конфиг не загрузился: %s\n", cfg_path);
        /* не умираем — панель должна подняться даже без конфига */
    }
    int dry = ws_cfg_get_bool("dry_run", 0);
    ws_state_init(dry);
    wlog("wilyscoutd стартует (конфиг %s%s)", cfg_path,
         dry ? ", DRY-RUN" : "");

    char err[256];
    int lfd = -1;
    if (ws_httpd_start(&lfd, err, sizeof err) != 0) {
        wlog("панель не поднялась: %s", err);
        return 1;
    }

    pthread_t th;
    pthread_create(&th, NULL, worker, NULL);

    if (!no_auto && ws_cfg_get_int("enabled", 1) &&
        ws_cfg_get_int("connect_on_start", 1)) {
        push_job(JOB_CONNECT);
    } else {
        wlog("автоподключение не запущено");
    }

    /* главный цикл: poll(1 c) → httpd + watchdog */
    struct pollfd pfd[24];
    int in_fds[8], out_fds[8];
    while (!g_stop) {
        for (int i = 0; i < 8; i++) { in_fds[i] = -1; out_fds[i] = -1; }
        ws_httpd_client_fds(in_fds, 8, out_fds, 8);

        pfd[0].fd = lfd;
        pfd[0].events = POLLIN;
        pfd[0].revents = 0;
        int idx = 1;
        for (int i = 0; i < 8 && idx < 24; i++) {
            if (in_fds[i] < 0) continue;
            pfd[idx].fd = in_fds[i];
            pfd[idx].events = POLLIN;
            pfd[idx].revents = 0;
            idx++;
        }
        for (int i = 0; i < 8 && idx < 24; i++) {
            if (out_fds[i] < 0) continue;
            pfd[idx].fd = out_fds[i];
            pfd[idx].events = POLLOUT;
            pfd[idx].revents = 0;
            idx++;
        }

        int r = poll(pfd, (nfds_t)idx, 1000);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r > 0) {
            if (pfd[0].revents & POLLIN) ws_httpd_accept();
            for (int i = 1; i < idx; i++) {
                if (pfd[i].revents)
                    ws_httpd_client_event(pfd[i].fd, pfd[i].revents);
            }
        }
        watchdog();
    }

    wlog("остановка…");
    push_job(JOB_QUIT);
    pthread_join(th, NULL);
    ws_httpd_stop();
    wlog("пока");
    return 0;
}
