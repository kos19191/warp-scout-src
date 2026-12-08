/* checks.h — проверки из-под туннеля (порт разделов «Проверка связи» README). */
#include "checks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "ws_util.h"

typedef struct {
    const char *name;
    const char *url;
    int expect_204; /* 1 → только 204 считается успехом */
} site_t;

static const site_t SITES[] = {
    { "google204",  "https://www.google.com/generate_204", 1 },
    { "youtube",    "https://m.youtube.com", 0 },
    { "chatgpt",    "https://chatgpt.com", 0 },
    { "telegram",   "https://web.telegram.org", 0 },
    { "discord",    "https://discord.com", 0 },
    { "whatsapp",   "https://web.whatsapp.com", 0 },
    { "x",          "https://x.com", 0 },
    { "control",    "https://ru.wikipedia.org", 0 },
    { NULL, NULL, 0 }
};

static const char UA[] =
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36";

static int64_t t_ms(void) { return ws_now_ms(); }

/* HTTP-код страницы: curl -w %{http_code}. 0 — недоступна. */
static int http_code(const char *url, int *ms_out)
{
    char out[32] = "000";
    int64_t t0 = t_ms();
    char *argv[] = {
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
        "--connect-timeout", "3", "--max-time", "6",
        "-A", (char *)UA, (char *)url, NULL
    };
    int rc = ws_run(argv, out, sizeof out, 8);
    if (ms_out) *ms_out = (int)(t_ms() - t0);
    if (rc != 0) return 0;
    return atoi(out);
}

/* Запрос с выводом тела (trace, DoH). */
static int http_body(const char *url, const char *accept,
                     char *out, size_t cap, int *ms_out)
{
    int64_t t0 = t_ms();
    char *argv[16];
    int i = 0;
    argv[i++] = "curl";
    argv[i++] = "-sf";
    argv[i++] = "-m";
    argv[i++] = "6";
    if (accept) {
        argv[i++] = "-H";
        argv[i++] = (char *)accept;
    }
    argv[i++] = "-A";
    argv[i++] = (char *)UA;
    argv[i++] = (char *)url;
    argv[i] = NULL;
    int rc = ws_run(argv, out, cap, 8);
    if (ms_out) *ms_out = (int)(t_ms() - t0);
    return rc;
}

/* Разбор строк key=value (cdn-cgi/trace — не JSON). */
static int kv_get(const char *body, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = body;
    while ((p = strstr(p, key)) != NULL) {
        if ((p == body || p[-1] == '\n') && p[klen] == '=') {
            snprintf(out, cap, "%s", p + klen + 1);
            char *nl = strchr(out, '\n');
            if (nl) *nl = 0;
            return 1;
        }
        p += klen;
    }
    return 0;
}

/* trace: warp=on, ip=, loc= */
static void run_trace(char *ip, size_t ipcap, char *region, size_t regcap,
                      int *warp, ws_check_t *chk)
{
    char body[4096];
    int64_t t0 = t_ms();
    int rc = http_body("https://www.cloudflare.com/cdn-cgi/trace", NULL,
                       body, sizeof body, NULL);
    chk->ms = (int)(t_ms() - t0);
    snprintf(chk->name, sizeof chk->name, "trace");
    if (rc != 0 || !body[0]) {
        chk->ok = 0;
        return;
    }
    char v[64];
    if (kv_get(body, "warp", v, sizeof v) && strcmp(v, "on") == 0)
        *warp = 1;
    else
        *warp = 0;
    if (kv_get(body, "ip", v, sizeof v)) snprintf(ip, ipcap, "%s", v);
    if (kv_get(body, "loc", v, sizeof v)) snprintf(region, regcap, "%s", v);
    chk->ok = 1;
}

/* Первый A-ответ из DoH-JSON. */
static int doh_first(const char *url, char *out, size_t cap)
{
    static char body[8192];
    if (http_body(url, "accept: application/dns-json", body, sizeof body, NULL) != 0)
        return -1;
    /* ищем поле "data" внутри массива Answer */
    const char *p = strstr(body, "\"Answer\"");
    if (!p) p = body;
    if (!jget_str(p, "data", out, cap)) return -1;
    return 0;
}

/* A-запись из системного резолвера (busybox nslookup). */
static int system_a(char *out, size_t cap)
{
    char body[2048];
    char *argv[] = { "nslookup", "one.one.one.one", NULL };
    if (ws_run(argv, body, sizeof body, 5) != 0) return -1;
    /* после строки Name: берём первые Address: без двоеточия (не сервер) */
    char *p = strstr(body, "Name:");
    if (!p) p = body;
    char *a = strstr(p, "Address");
    while (a) {
        char *colon = strchr(a, ':');
        if (colon) {
            char val[64];
            if (sscanf(colon + 1, "%63s", val) == 1 && strchr(val, ':') == NULL &&
                strchr(val, '.') != NULL && strcmp(val, "127.0.0.1") != 0) {
                snprintf(out, cap, "%s", val);
                return 0;
            }
        }
        a = strstr(a + 7, "Address");
    }
    return -1;
}

int ws_checks_run(ws_check_t *out, int cap,
                  char *exit_ip, size_t ipcap,
                  char *region, size_t regcap,
                  int *warp_on)
{
    int n = 0;
    *warp_on = -1;
    exit_ip[0] = 0;
    region[0] = 0;

    /* trace первым — он даёт warp и регион */
    if (n < cap) {
        memset(&out[n], 0, sizeof out[n]);
        run_trace(exit_ip, ipcap, region, regcap, warp_on, &out[n]);
        n++;
    }

    for (int i = 0; SITES[i].name && n < cap; i++) {
        memset(&out[n], 0, sizeof out[n]);
        snprintf(out[n].name, sizeof out[n].name, "%s", SITES[i].name);
        int ms = 0;
        int code = http_code(SITES[i].url, &ms);
        out[n].ms = ms;
        if (SITES[i].expect_204) out[n].ok = (code == 204);
        else out[n].ok = (code >= 200 && code < 400);
        n++;
    }

    /* DNS: системный резолвер против двух независимых DoH */
    if (n < cap) {
        memset(&out[n], 0, sizeof out[n]);
        snprintf(out[n].name, sizeof out[n].name, "dns");
        int64_t t0 = t_ms();
        char sys[64] = "", cf[64] = "", g[64] = "";
        int have_sys = system_a(sys, sizeof sys) == 0;
        int have_cf = doh_first(
            "https://cloudflare-dns.com/dns-query?name=one.one.one.one&type=A",
            cf, sizeof cf) == 0;
        int have_g = doh_first(
            "https://dns.google/resolve?name=one.one.one.one&type=A",
            g, sizeof g) == 0;
        out[n].ms = (int)(t_ms() - t0);
        if (have_cf && have_g) {
            /* расхождение DoH-провайдеров — уже подмена; расхождение с
             * системным — тем более */
            int ok = (strcmp(cf, g) == 0);
            if (have_sys && strcmp(sys, cf) != 0 && strcmp(sys, g) != 0) ok = 0;
            out[n].ok = ok;
        } else {
            out[n].ok = -1; /* нет данных (нет сети/DoH) */
        }
        n++;
    }
    return n;
}
