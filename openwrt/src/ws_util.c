/* ws_util.c — реализация общих утилит. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ws_util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---------------------------------------------------------------- журнал */

static pthread_mutex_t g_jmu = PTHREAD_MUTEX_INITIALIZER;
static char g_j[WS_JOURNAL_LINES][WS_JOURNAL_WIDTH];
static int g_jhead = 0; /* следующая строка для записи */
static int g_jcount = 0;

static void journal_push(const char *line)
{
    pthread_mutex_lock(&g_jmu);
    snprintf(g_j[g_jhead], WS_JOURNAL_WIDTH, "%s", line);
    g_jhead = (g_jhead + 1) % WS_JOURNAL_LINES;
    if (g_jcount < WS_JOURNAL_LINES) g_jcount++;
    pthread_mutex_unlock(&g_jmu);
}

void wlog(const char *fmt, ...)
{
    char line[WS_JOURNAL_WIDTH];
    char msg[WS_JOURNAL_WIDTH - 32];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);
    snprintf(line, sizeof line, "%02d:%02d:%02d.%03d  %s",
             tm.tm_hour, tm.tm_min, tm.tm_sec, (int)(ts.tv_nsec / 1000000), msg);
    journal_push(line);
    fprintf(stderr, "%s\n", line);
}

void wlog_clear(void)
{
    pthread_mutex_lock(&g_jmu);
    g_jhead = 0;
    g_jcount = 0;
    pthread_mutex_unlock(&g_jmu);
}

static void json_escape(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    for (const char *p = src; *p && o + 7 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { dst[o++] = '\\'; dst[o++] = (char)c; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c < 0x20) { o += snprintf(dst + o, cap - o, "\\u%04x", c); }
        else dst[o++] = (char)c;
    }
    dst[o] = 0;
}

size_t ws_journal_json(char *out, size_t cap, int n)
{
    size_t o = 0;
    if (cap < 3) { if (cap) out[0] = 0; return 0; }
    out[o++] = '[';
    pthread_mutex_lock(&g_jmu);
    if (n > g_jcount) n = g_jcount;
    if (n < 0) n = 0;
    /* идём от самых старых из последних n */
    int start = (g_jhead - n + WS_JOURNAL_LINES * 2) % WS_JOURNAL_LINES;
    for (int i = 0; i < n; i++) {
        const char *line = g_j[(start + i) % WS_JOURNAL_LINES];
        char esc[WS_JOURNAL_WIDTH * 2];
        json_escape(esc, sizeof esc, line);
        int w = snprintf(out + o, cap - o, "%s\"%s\"", i ? "," : "", esc);
        if (w < 0 || (size_t)w >= cap - o) { o = cap - 1; break; }
        o += (size_t)w;
    }
    pthread_mutex_unlock(&g_jmu);
    if (o + 1 < cap) out[o++] = ']';
    out[o] = 0;
    return o;
}

/* ---------------------------------------------------------------- время */

int64_t ws_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

time_t ws_now(void)
{
    return time(NULL);
}

int64_t ws_wall_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---------------------------------------------------------------- random */

int ws_random(void *buf, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

/* ------------------------------------------------------------- base64 */

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int ws_b64decode(const char *in, uint8_t *out, size_t outcap)
{
    int acc = 0, bits = 0;
    size_t o = 0;
    for (const char *p = in; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') continue;
        if (*p == '=') break;
        const char *v = strchr(B64, *p);
        if (!v) return -1;
        acc = (acc << 6) | (int)(v - B64);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outcap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return (int)o;
}

int ws_b64encode(const uint8_t *in, size_t inlen, char *out, size_t outcap)
{
    size_t need = ((inlen + 2) / 3) * 4 + 1;
    if (outcap < need) return -1;
    size_t o = 0, i = 0;
    while (i + 3 <= inlen) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = B64[(n >> 18) & 63];
        out[o++] = B64[(n >> 12) & 63];
        out[o++] = B64[(n >> 6) & 63];
        out[o++] = B64[n & 63];
        i += 3;
    }
    if (inlen - i == 1) {
        uint32_t n = (uint32_t)in[i] << 16;
        out[o++] = B64[(n >> 18) & 63];
        out[o++] = B64[(n >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (inlen - i == 2) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64[(n >> 18) & 63];
        out[o++] = B64[(n >> 12) & 63];
        out[o++] = B64[(n >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = 0;
    return (int)o;
}

/* ------------------------------------------------------------ подпроцессы */

int ws_run(char *const argv[], char *out, size_t outcap, int timeout_s)
{
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        if (out && outcap) snprintf(out, outcap, "pipe: %s", strerror(errno));
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], 1);
        dup2(pipefd[1], 2);
        close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);

    size_t o = 0;
    if (out && outcap) out[0] = 0;
    int64_t deadline = timeout_s > 0 ? ws_now_ms() + (int64_t)timeout_s * 1000 : 0;
    int status = 0;
    int done = 0;

    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(pipefd[0], &rf);
        struct timeval tv;
        int64_t now = ws_now_ms();
        int64_t remain = deadline ? deadline - now : 1000;
        if (remain < 0) remain = 0;
        tv.tv_sec = (time_t)(remain / 1000);
        tv.tv_usec = (suseconds_t)((remain % 1000) * 1000);
        if (!deadline) { tv.tv_sec = 1; tv.tv_usec = 0; }

        int r = select(pipefd[0] + 1, &rf, NULL, NULL, &tv);
        if (r > 0 && FD_ISSET(pipefd[0], &rf)) {
            char buf[1024];
            ssize_t n = read(pipefd[0], buf, sizeof buf);
            if (n > 0) {
                if (out && outcap && o < outcap - 1) {
                    size_t take = (size_t)n;
                    if (take > outcap - 1 - o) take = outcap - 1 - o;
                    memcpy(out + o, buf, take);
                    o += take;
                    out[o] = 0;
                }
            } else if (n == 0) {
                done = 1; /* пайп закрыт */
            }
        }
        if (done) break;
        if (deadline && ws_now_ms() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pipefd[0]);
            if (out && outcap && o < outcap) out[o] = 0;
            return -2;
        }
        /* не зависли ли мы в waitpid: проверяем завершение */
        if (waitpid(pid, &status, WNOHANG) == pid) {
            /* дочитаем остаток */
            for (;;) {
                char buf[1024];
                ssize_t n = read(pipefd[0], buf, sizeof buf);
                if (n <= 0) break;
                if (out && outcap && o < outcap - 1) {
                    size_t take = (size_t)n;
                    if (take > outcap - 1 - o) take = outcap - 1 - o;
                    memcpy(out + o, buf, take);
                    o += take;
                    out[o] = 0;
                }
            }
            close(pipefd[0]);
            if (WIFEXITED(status)) return WEXITSTATUS(status);
            return -1;
        }
    }
    /* пайп закрыт — дожидаемся процесса */
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    close(pipefd[0]);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

int ws_run_quiet(char *const argv[], int timeout_s)
{
    char sink[256];
    return ws_run(argv, sink, sizeof sink, timeout_s);
}
