/* cfg.c — чтение/запись UCI-конфига wilyscout. */
#include "cfg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "ws_util.h"

static char g_path[256];
static char g_keys[WS_CFG_MAX][WS_KEY_MAX];
static char g_vals[WS_CFG_MAX][WS_VAL_MAX];
static int g_n = 0;

const char *const WS_CFG_EDITABLE[] = {
    "enabled", "connect_on_start", "interface", "mtu", "address", "keepalive",
    "dns", "ipv6", "panel_bind", "panel_port", "panel_token",
    "scan_count", "scan_concurrency", "scan_attempts", "scan_timeout",
    "dry_run", "private_key", "peer_public", "last_endpoint", "endpoints",
    "pool_mode", NULL
};

static void trim(char *s)
{
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t l = strlen(s);
    while (l && (s[l - 1] == ' ' || s[l - 1] == '\t' || s[l - 1] == '\n' || s[l - 1] == '\r'))
        s[--l] = 0;
}

/* Снимает кавычки вокруг значения UCI; незакрытая кавычка — значение
 * продолжается на следующей строке (длинные списки endpoints). */
static void unquote_open(char *s)
{
    if (s[0] == '\'' || s[0] == '"') {
        size_t l = strlen(s);
        memmove(s, s + 1, l);
    }
}

static void unquote_close(char *s, char q)
{
    char *cl = strchr(s, q);
    if (cl) *cl = 0;
}

/* Дочитывает продолжение значения до закрывающей кавычки (саму кавычку убирает). */
static void read_continuation(char *val, size_t valcap, FILE *f, char q)
{
    char line[600];
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\r') continue;
        char *cl = strchr(p, q);
        if (cl) *cl = 0;
        size_t l = strlen(val);
        size_t add = strlen(p);
        if (l + add + 2 >= valcap) break;
        val[l] = ' ';
        memcpy(val + l + 1, p, add + 1);
        if (cl) break;
    }
}

int ws_cfg_load(const char *path)
{
    snprintf(g_path, sizeof g_path, "%s", path);
    g_n = 0;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[600];
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++; /* UCI-отступы */
        if (*p == '#' || *p == '\n' || *p == '\r') continue;
        if (strncmp(p, "option", 6) == 0 && (p[6] == ' ' || p[6] == '\t')) {
            p += 6;
            while (*p == ' ' || *p == '\t') p++;
            char key[WS_KEY_MAX] = "", val[WS_VAL_MAX] = "";
            if (sscanf(p, "%39s", key) != 1) continue;
            char *v = p + strlen(key);
            while (*v == ' ' || *v == '\t') v++;
            snprintf(val, sizeof val, "%s", v);
            trim(val);
            if (val[0] == '\'' || val[0] == '"') {
                char q = val[0];
                unquote_open(val);
                if (strchr(val, q))
                    unquote_close(val, q);
                else
                    read_continuation(val, sizeof val, f, q);
                trim(val);
            }
            if (g_n < WS_CFG_MAX) {
                snprintf(g_keys[g_n], WS_KEY_MAX, "%s", key);
                snprintf(g_vals[g_n], WS_VAL_MAX, "%s", val);
                g_n++;
            }
        }
        /* config-строки игнорируем: у нас один раздел main */
    }
    fclose(f);
    return 0;
}

int ws_cfg_save(void)
{
    if (!g_path[0]) return -1;
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp", g_path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "config wilyscout 'main'\n");
    for (int i = 0; i < g_n; i++) {
        /* экранирование одинарной кавычки как в UCI: ' → '\' */
        fprintf(f, "\toption %s '", g_keys[i]);
        for (const char *p = g_vals[i]; *p; p++) {
            if (*p == '\'') fputs("'\\''", f);
            else fputc(*p, f);
        }
        fprintf(f, "'\n");
    }
    fclose(f);
    if (rename(tmp, g_path) != 0) return -1;
    return 0;
}

const char *ws_cfg_path(void) { return g_path; }

const char *ws_cfg_get(const char *key, const char *def)
{
    for (int i = 0; i < g_n; i++)
        if (strcmp(g_keys[i], key) == 0) return g_vals[i];
    return def;
}

long ws_cfg_get_int(const char *key, long def)
{
    const char *v = ws_cfg_get(key, NULL);
    if (!v || !*v) return def;
    return strtol(v, NULL, 10);
}

int ws_cfg_get_bool(const char *key, int def)
{
    const char *v = ws_cfg_get(key, NULL);
    if (!v || !*v) return def;
    return v[0] == '1' || v[0] == 'y' || v[0] == 'Y' || v[0] == 't' || v[0] == 'T';
}

void ws_cfg_set(const char *key, const char *val)
{
    for (int i = 0; i < g_n; i++) {
        if (strcmp(g_keys[i], key) == 0) {
            snprintf(g_vals[i], WS_VAL_MAX, "%s", val);
            return;
        }
    }
    if (g_n < WS_CFG_MAX) {
        snprintf(g_keys[g_n], WS_KEY_MAX, "%s", key);
        snprintf(g_vals[g_n], WS_VAL_MAX, "%s", val);
        g_n++;
    }
}

void ws_cfg_json(char *out, size_t cap)
{
    jbuf_t j;
    jb_init(&j, out, cap);
    jb_open_obj(&j);
    for (int i = 0; WS_CFG_EDITABLE[i]; i++) {
        const char *k = WS_CFG_EDITABLE[i];
        /* private_key не отдаём наружу целиком — только «задан/пуст» */
        if (strcmp(k, "private_key") == 0) {
            const char *v = ws_cfg_get(k, "");
            jb_str(&j, k, (v && *v) ? "<set>" : "");
            continue;
        }
        if (strcmp(k, "panel_token") == 0) {
            const char *v = ws_cfg_get(k, "");
            jb_str(&j, k, (v && *v) ? "<set>" : "");
            continue;
        }
        jb_str(&j, k, ws_cfg_get(k, ""));
    }
    jb_close_obj(&j);
}
