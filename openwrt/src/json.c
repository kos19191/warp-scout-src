/* json.c — минимальный разбор/запись JSON. */
#include "json.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------- разбор */

static const char *find_key(const char *js, const char *key)
{
    char pat[96];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = js;
    size_t plen = strlen(pat);
    while ((p = strstr(p, pat)) != NULL) {
        const char *q = p + plen;
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q == ':') {
            q++;
            while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
            return q; /* указатель на значение */
        }
        p += plen;
    }
    return NULL;
}

static int decode_string(const char *p, char *out, size_t cap)
{
    if (*p != '"') return 0;
    p++;
    size_t o = 0;
    while (*p && *p != '"') {
        char c = *p;
        if (c == '\\') {
            p++;
            switch (*p) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'u': {
                /* упрощённо: \u00XX → байт (для ASCII-данных достаточно) */
                unsigned v = 0;
                for (int i = 1; i <= 4 && p[i]; i++) {
                    char h = p[i];
                    v <<= 4;
                    if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                }
                p += 4;
                c = (char)v;
                break;
            }
            default: c = *p; break;
            }
        }
        if (o + 1 >= cap) return 0;
        out[o++] = c;
        p++;
    }
    if (*p != '"') return 0;
    out[o] = 0;
    return 1;
}

int jget_str(const char *js, const char *key, char *out, size_t cap)
{
    const char *v = find_key(js, key);
    if (!v) return 0;
    return decode_string(v, out, cap);
}

/* ------------------------------------------------------------- запись */

static void put(jbuf_t *j, const char *s, size_t n)
{
    if (j->err) return;
    if (j->len + n + 1 > j->cap) { j->err = 1; return; }
    memcpy(j->buf + j->len, s, n);
    j->len += n;
    j->buf[j->len] = 0;
}

void jb_init(jbuf_t *j, char *buf, size_t cap)
{
    j->buf = buf;
    j->cap = cap;
    j->len = 0;
    j->err = 0;
    if (cap) buf[0] = 0;
}

void jb_comma(jbuf_t *j)
{
    if (j->len > 0) {
        char c = j->buf[j->len - 1];
        if (c != '{' && c != '[' && c != ',') put(j, ",", 1);
    }
}

void jb_open_obj(jbuf_t *j) { jb_comma(j); put(j, "{", 1); }
void jb_close_obj(jbuf_t *j) { put(j, "}", 1); }
void jb_open_arr(jbuf_t *j) { jb_comma(j); put(j, "[", 1); }
void jb_close_arr(jbuf_t *j) { put(j, "]", 1); }
void jb_raw(jbuf_t *j, const char *raw) { jb_comma(j); put(j, raw, strlen(raw)); }

static void put_escaped(jbuf_t *j, const char *s)
{
    put(j, "\"", 1);
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            char b[2] = { '\\', (char)c };
            put(j, b, 2);
        } else if (c == '\n') { put(j, "\\n", 2); }
        else if (c == '\t') { put(j, "\\t", 2); }
        else if (c < 0x20) {
            char b[8];
            snprintf(b, sizeof b, "\\u%04x", c);
            put(j, b, 6);
        } else put(j, (const char *)&c, 1);
    }
    put(j, "\"", 1);
}

void jb_str(jbuf_t *j, const char *key, const char *val)
{
    jb_comma(j);
    put(j, "\"", 1);
    put(j, key, strlen(key));
    put(j, "\":", 2);
    put_escaped(j, val);
}

void jb_int(jbuf_t *j, const char *key, long long val)
{
    jb_comma(j);
    char b[40];
    snprintf(b, sizeof b, "\"%s\":%lld", key, val);
    put(j, b, strlen(b));
}

void jb_bool(jbuf_t *j, const char *key, int val)
{
    jb_comma(j);
    char b[48];
    snprintf(b, sizeof b, "\"%s\":%s", key, val ? "true" : "false");
    put(j, b, strlen(b));
}
