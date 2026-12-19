/* tunnel.c — управление ядревым WireGuard через wg/ip/uci. */
#include "tunnel.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cfg.h"
#include "ws_util.h"

#define WS_RUNDIR "/var/run/wilyscout"

static int g_have_if = 0;   /* интерфейс поднят нами */
static char g_ifname[16] = "warp0";
static char g_endpoint[80];
static int g_dns_applied = 0;

static const char *ifname(void)
{
    snprintf(g_ifname, sizeof g_ifname, "%s",
             ws_cfg_get("interface", "warp0"));
    return g_ifname;
}

static int dry(void) { return ws_cfg_get_bool("dry_run", 0); }

/* Запуск с логом. quiet_cmd — не логировать успех (для частых операций). */
static int run(char *const argv[], int log_ok)
{
    char out[512];
    int rc = ws_run(argv, out, sizeof out, 15);
    if (rc == 0) {
        if (log_ok) wlog("  $ %s %s", argv[0], argv[1] ? argv[1] : "");
        return 0;
    }
    /* убрать переводы строк для журнала */
    for (char *p = out; *p; p++) if (*p == '\n' || *p == '\r') *p = ' ';
    if (rc == -2) wlog("  ! %s: таймаут", argv[0]);
    else wlog("  ! %s → %d: %s", argv[0], rc, out[0] ? out : "нет вывода");
    return rc == 0 ? 0 : -1;
}

static int run_dry(char *const argv[], int log_ok)
{
    if (dry()) {
        char line[300];
        size_t o = 0;
        for (int i = 0; argv[i]; i++)
            o += (size_t)snprintf(line + o, sizeof line - o, "%s%s",
                                  i ? " " : "", argv[i]);
        wlog("  [dry] %s", line);
        return 0;
    }
    return run(argv, log_ok);
}

int ws_resolve_ipv4(const char *host, char *out, size_t cap)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &sa->sin_addr, out, (socklen_t)cap);
    freeaddrinfo(res);
    return 0;
}

/* Физический шлюз: "via X dev Y" либо "default dev Y" (pppoe). */
static int detect_wan(char *gw, size_t gwcap, char *dev, size_t devcap)
{
    (void)gwcap;
    (void)devcap;
    char out[512];
    char *argv[] = { "ip", "-4", "route", "show", "default", NULL };
    if (ws_run(argv, out, sizeof out, 4) != 0) return -1;
    gw[0] = 0;
    dev[0] = 0;
    char *v = strstr(out, "via ");
    if (v) sscanf(v + 4, "%31s", gw);
    char *d = strstr(out, " dev ");
    if (d) sscanf(d + 5, "%31s", dev);
    return (dev[0] || gw[0]) ? 0 : -1;
}

static void bypass_add(const char *ip, const char *gw, const char *dev)
{
    char line[160];
    char fpath[80];
    snprintf(fpath, sizeof fpath, "%s/bypass.txt", WS_RUNDIR);
    FILE *f = fopen(fpath, "a");
    if (f) { fprintf(f, "%s\n", ip); fclose(f); }

    if (gw[0])
        snprintf(line, sizeof line, "%s/32 via %s dev %s", ip, gw, dev);
    else
        snprintf(line, sizeof line, "%s/32 dev %s", ip, dev);

    static char args[8][48];
    int n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(line, " ", &save); tok && n < 8;
         tok = strtok_r(NULL, " ", &save)) {
        snprintf(args[n], sizeof args[n], "%s", tok);
        n++;
    }
    char *argv[12];
    argv[0] = "ip";
    argv[1] = "route";
    argv[2] = "replace";
    for (int i = 0; i < n; i++) argv[3 + i] = args[i];
    argv[3 + n] = NULL;
    run_dry(argv, 0);
}

int ws_tunnel_up(const char *endpoint, const ws_account_t *acc,
                 char *err, size_t errcap)
{
    const char *ifn = ifname();
    if (errcap) err[0] = 0;

    char host[64], ip[46];
    unsigned port = 0;
    if (sscanf(endpoint, "%63[^:]:%u", host, &port) != 2 || port == 0) {
        snprintf(err, errcap, "плохой endpoint: %s", endpoint);
        return -1;
    }
    if (ws_resolve_ipv4(host, ip, sizeof ip) != 0) {
        snprintf(err, errcap, "не разрешился %s", host);
        return -1;
    }
    char ep_ip[80];
    snprintf(ep_ip, sizeof ep_ip, "%s:%u", ip, port);

    wlog("точка входа: %s (было %s)", ep_ip, endpoint);

    /* 0. чистый лист: снимаем предыдущий интерфейс, если был */
    if (g_have_if) ws_tunnel_down();

    mkdir(WS_RUNDIR, 0700);

    /* 1. физический шлюз и bypass-маршрут к точке */
    char gw[32] = "", dev[32] = "";
    if (detect_wan(gw, sizeof gw, dev, sizeof dev) != 0) {
        wlog("не нашёл default-маршрут WAN — точка пойдёт по таблице main как есть");
    }
    bypass_add(ip, gw, dev);

    /* 2. приватный ключ во временный файл (0600) */
    char keyfile[96];
    snprintf(keyfile, sizeof keyfile, "%s/priv.key", WS_RUNDIR);
    if (!dry()) {
        FILE *f = fopen(keyfile, "w");
        if (!f) {
            snprintf(err, errcap, "не открылся %s", keyfile);
            return -1;
        }
        /* wg ожидает base64 */
        char b64[64];
        ws_b64encode(acc->priv, 32, b64, sizeof b64);
        fprintf(f, "%s\n", b64);
        fclose(f);
        chmod(keyfile, 0600);
    }

    /* 3. интерфейс wireguard */
    if (!dry()) {
        char *chk[] = { "ip", "link", "show", (char *)ifn, NULL };
        char sink[64];
        if (ws_run(chk, sink, sizeof sink, 4) != 0) {
            char *add[] = { "ip", "link", "add", (char *)ifn, "type",
                            "wireguard", NULL };
            if (run_dry(add, 0) != 0) {
                snprintf(err, errcap, "нет kmod-wireguard (ip link add)");
                return -1;
            }
        }
    } else {
        char *add[] = { "ip", "link", "add", (char *)ifn, "type",
                        "wireguard", NULL };
        run_dry(add, 0);
    }

    /* 4. wg set: ключ, пир, endpoint, keepalive, allowed-ips */
    {
        char peer_b64[64];
        ws_b64encode(acc->peer, 32, peer_b64, sizeof peer_b64);
        long ka = ws_cfg_get_int("keepalive", 25);
        int v6 = ws_cfg_get_bool("ipv6", 0);
        char allowed[64];
        snprintf(allowed, sizeof allowed, "0.0.0.0/0%s", v6 ? ",::/0" : "");
        char *argv[] = {
            "wg", "set", (char *)ifn,
            "private-key", keyfile,
            "peer", peer_b64,
            "endpoint", ep_ip,
            "persistent-keepalive", NULL /* заполним */,
            "allowed-ips", allowed,
            NULL
        };
        static char ka_buf[8];
        snprintf(ka_buf, sizeof ka_buf, "%ld", ka);
        argv[10] = ka_buf;
        if (run_dry(argv, 0) != 0) {
            snprintf(err, errcap, "wg set не прошёл");
            return -1;
        }
        /* pub пира — для будущей переотправки handshake */
        char ppath[96];
        snprintf(ppath, sizeof ppath, "%s/peer.pub", WS_RUNDIR);
        FILE *pf = fopen(ppath, "w");
        if (pf) { fprintf(pf, "%s\n", peer_b64); fclose(pf); }
    }

    /* 5. адрес и MTU */
    {
        const char *addr = ws_cfg_get("address", acc->ipv4[0] ? acc->ipv4
                                                              : "172.16.0.2");
        long mtu = ws_cfg_get_int("mtu", 1280);
        char addr32[64];
        snprintf(addr32, sizeof addr32, "%s/32", addr);
        char *a1[] = { "ip", "addr", "replace", addr32, "dev", (char *)ifn, NULL };
        run_dry(a1, 0);
        char mtus[8];
        snprintf(mtus, sizeof mtus, "%ld", mtu);
        char *a2[] = { "ip", "link", "set", "dev", (char *)ifn, "mtu", mtus,
                       "up", NULL };
        run_dry(a2, 0);
        if (ws_cfg_get_bool("ipv6", 0) && acc->ipv6[0]) {
            char addr128[80];
            snprintf(addr128, sizeof addr128, "%s/128", acc->ipv6);
            char *a3[] = { "ip", "-6", "addr", "replace", addr128, "dev",
                           (char *)ifn, NULL };
            run_dry(a3, 0);
        }
    }

    /* 6. триггер инициации: пакет в очередь ядра wg (ping -I в обход
     * маршрутов — трафик ещё НЕ перехвачен, системный путь цел) */
    if (!dry()) {
        char *pr[] = { "ping", "-c", "1", "-W", "2", "-I", (char *)ifn,
                       "1.1.1.1", NULL };
        char sink[64];
        ws_run(pr, sink, sizeof sink, 4);
    }

    snprintf(g_endpoint, sizeof g_endpoint, "%s", ep_ip);
    g_have_if = 1;
    wlog("wg поднят: %s dev %s (трафик пока не перехвачен — ждём handshake)",
         ep_ip, ifn);
    return 0;
}

/* Активация ПОСЛЕ успешного handshake: маршруты полного туннеля и DNS.
 * Раньше это применяалось внутри ws_tunnel_up: при неудачном handshake
 * роутер оставался с мёртвым warp0 — DNS умирал, скан шёл в чёрную дыру
 * («живых:0» у всех точек). */
void ws_tunnel_activate(void)
{
    const char *ifn = ifname();

    /* маршруты полного туннеля (default не трогаем) */
    {
        char *r1[] = { "ip", "route", "replace", "0.0.0.0/1", "dev",
                       (char *)ifn, NULL };
        run_dry(r1, 0);
        char *r2[] = { "ip", "route", "replace", "128.0.0.0/1", "dev",
                       (char *)ifn, NULL };
        run_dry(r2, 0);
        if (ws_cfg_get_bool("ipv6", 0)) {
            char *r3[] = { "ip", "-6", "route", "replace", "::/1", "dev",
                           (char *)ifn, NULL };
            run_dry(r3, 0);
            char *r4[] = { "ip", "-6", "route", "replace", "8000::/1", "dev",
                           (char *)ifn, NULL };
            run_dry(r4, 0);
        }
    }

    /* DNS через туннель: dnsmasq → наш resolver */
    {
        const char *dns = ws_cfg_get("dns", "");
        if (dns[0] && !dry()) {
            char orig[128];
            char *g[] = { "uci", "-q", "get", "dhcp.@dnsmasq[0].server", NULL };
            ws_run(g, orig, sizeof orig, 5);
            char opath[96];
            snprintf(opath, sizeof opath, "%s/dns.orig", WS_RUNDIR);
            FILE *f = fopen(opath, "w");
            if (f) { fputs(orig, f); fclose(f); }
            char setcmd[160];
            snprintf(setcmd, sizeof setcmd, "dhcp.@dnsmasq[0].server=%s", dns);
            char *s1[] = { "uci", "set", setcmd, NULL };
            if (run(s1, 0) == 0) {
                char *s2[] = { "uci", "commit", "dhcp", NULL };
                run(s2, 0);
                char *s3[] = { "/etc/init.d/dnsmasq", "restart", NULL };
                run(s3, 0);
                g_dns_applied = 1;
                wlog("dnsmasq → %s (через туннель)", dns);
            }
        } else if (dns[0]) {
            wlog("  [dry] dnsmasq → %s", dns);
            g_dns_applied = 1;
        }
    }

    wlog("туннель активирован: маршруты+DNS через %s", ifn);
}

int ws_tunnel_down(void)
{
    const char *ifn = ifname();
    if (dry()) {
        wlog("  [dry] снятие туннеля %s", ifn);
        g_have_if = 0;
        g_dns_applied = 0;
        return 0;
    }

    /* маршруты полного туннеля */
    char *r1[] = { "ip", "route", "del", "0.0.0.0/1", "dev", (char *)ifn, NULL };
    run(r1, 0);
    char *r2[] = { "ip", "route", "del", "128.0.0.0/1", "dev", (char *)ifn, NULL };
    run(r2, 0);
    if (ws_cfg_get_bool("ipv6", 0)) {
        char *r3[] = { "ip", "-6", "route", "del", "::/1", "dev", (char *)ifn, NULL };
        run(r3, 0);
        char *r4[] = { "ip", "-6", "route", "del", "8000::/1", "dev", (char *)ifn, NULL };
        run(r4, 0);
    }

    /* DNS обратно */
    if (g_dns_applied) {
        char opath[96];
        snprintf(opath, sizeof opath, "%s/dns.orig", WS_RUNDIR);
        FILE *f = fopen(opath, "r");
        if (f) {
            char orig[128] = "";
            if (fgets(orig, sizeof orig, f)) {
                size_t l = strlen(orig);
                while (l && (orig[l - 1] == '\n' || orig[l - 1] == '\r'))
                    orig[--l] = 0;
                if (orig[0]) {
                    char setcmd[160];
                    snprintf(setcmd, sizeof setcmd,
                             "dhcp.@dnsmasq[0].server=%s", orig);
                    char *s1[] = { "uci", "set", setcmd, NULL };
                    run(s1, 0);
                } else {
                    char *s1[] = { "uci", "-q", "delete",
                                   "dhcp.@dnsmasq[0].server", NULL };
                    run(s1, 0);
                }
                char *s2[] = { "uci", "commit", "dhcp", NULL };
                run(s2, 0);
                char *s3[] = { "/etc/init.d/dnsmasq", "restart", NULL };
                run(s3, 0);
                wlog("dnsmasq восстановлен");
            }
            fclose(f);
            remove(opath);
        }
        g_dns_applied = 0;
    }

    /* bypass-маршруты к точкам */
    char bpath[96];
    snprintf(bpath, sizeof bpath, "%s/bypass.txt", WS_RUNDIR);
    FILE *f = fopen(bpath, "r");
    if (f) {
        char ip[46];
        while (fgets(ip, sizeof ip, f)) {
            size_t l = strlen(ip);
            while (l && (ip[l - 1] == '\n' || ip[l - 1] == '\r')) ip[--l] = 0;
            if (!ip[0]) continue;
            char cidr[56];
            snprintf(cidr, sizeof cidr, "%s/32", ip);
            char *d[] = { "ip", "route", "del", cidr, NULL };
            run(d, 0);
        }
        fclose(f);
        remove(bpath);
    }

    /* интерфейс */
    char *del[] = { "ip", "link", "del", (char *)ifn, NULL };
    run(del, 0);

    char keyfile[96];
    snprintf(keyfile, sizeof keyfile, "%s/priv.key", WS_RUNDIR);
    remove(keyfile);

    g_have_if = 0;
    g_endpoint[0] = 0;
    wlog("туннель снят");
    return 0;
}

int ws_tunnel_handshake_age(void)
{
    if (dry()) return g_have_if ? 0 : -1;
    const char *ifn = ifname();
    char out[512];
    char *argv[] = { "wg", "show", (char *)ifn, "latest-handshakes", NULL };
    if (ws_run(argv, out, sizeof out, 4) != 0) return -1;
    /* строка: <pubkey>\t<unixtime> */
    char *tab = strchr(out, '\t');
    if (!tab) return -1;
    long ts = strtol(tab + 1, NULL, 10);
    if (ts <= 0) return -1;
    long age = (long)time(NULL) - ts;
    return age < 0 ? 0 : (int)age;
}

void ws_tunnel_stats(unsigned long long *rx, unsigned long long *tx)
{
    *rx = 0;
    *tx = 0;
    if (dry()) return;
    const char *ifn = ifname();
    char out[512];
    char *argv[] = { "wg", "show", (char *)ifn, "transfer", NULL };
    if (ws_run(argv, out, sizeof out, 4) != 0) return;
    /* <pub>\t<rx>\t<tx> */
    char *tab = strchr(out, '\t');
    if (!tab) return;
    char *tab2 = strchr(tab + 1, '\t');
    if (!tab2) return;
    *rx = strtoull(tab + 1, NULL, 10);
    *tx = strtoull(tab2 + 1, NULL, 10);
}

int ws_tunnel_wait_handshake(int timeout_s)
{
    if (dry()) return 0;
    for (int i = 0; i < timeout_s; i++) {
        int age = ws_tunnel_handshake_age();
        if (age >= 0 && age <= 60) return 0;
        sleep(1);
    }
    return -1;
}

void ws_tunnel_rehandshake(void)
{
    if (dry() || !g_have_if) return;
    const char *ifn = ifname();
    char peer_b64[64];
    /* peer берём из… нужен аккаунт — переустановка endpoint триггерит инициацию:
     * wg set <if> peer <pub> endpoint <ep> с тем же ep. Нам нужен pub пира —
     * храним его в файле при up. */
    char ppath[96];
    snprintf(ppath, sizeof ppath, "%s/peer.pub", WS_RUNDIR);
    FILE *f = fopen(ppath, "r");
    if (!f) return;
    if (!fgets(peer_b64, sizeof peer_b64, f)) { fclose(f); return; }
    fclose(f);
    size_t l = strlen(peer_b64);
    while (l && (peer_b64[l - 1] == '\n' || peer_b64[l - 1] == '\r'))
        peer_b64[--l] = 0;

    char *argv[] = { "wg", "set", (char *)ifn, "peer", peer_b64,
                     "endpoint", g_endpoint, NULL };
    wlog("повторная инициация handshake → %s", g_endpoint);
    run(argv, 0);
}
