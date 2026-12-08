/* test_probe.c — интеграционная проверка handshake против независимой реализации
 * (tools/fake_warp_endpoint.py).
 *
 * Использование:
 *   test_probe <host> <port> <client_priv_b64> <peer_pub_b64> [expect-cookie]
 *
 * Ожидаемый результат: handshake response (kind=RESPONSE) — с первой попытки или
 * после cookie-retry, если сервер в режиме --require-cookie. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "../src/wg.h"
#include "../src/ws_util.h"
#include "monocypher.h"

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: %s host port client_priv_b64 peer_pub_b64 [expect-cookie]\n",
                argv[0]);
        return 2;
    }
    const char *host = argv[1];
    int port = atoi(argv[2]);
    uint8_t priv[32], peer_pub[32], pub[32];
    if (ws_b64decode(argv[3], priv, sizeof priv) != 32 ||
        ws_b64decode(argv[4], peer_pub, sizeof peer_pub) != 32) {
        fprintf(stderr, "ключи: нужен base64 из 32 байт\n");
        return 2;
    }
    crypto_x25519_public_key(pub, priv);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket"); return 2; }
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &dst.sin_addr) != 1) {
        fprintf(stderr, "нужен IPv4-литерал: %s\n", host);
        return 2;
    }
    /* connect() обязателен: ICMP «port unreachable» приходит как ошибка чтения */
    if (connect(s, (struct sockaddr *)&dst, sizeof dst) != 0) {
        perror("connect");
        return 2;
    }

    int expect_cookie = argc > 5 && strcmp(argv[5], "expect-cookie") == 0;
    wg_initiation_t ini;
    uint8_t sender[4];
    ws_random(sender, 4);
    uint32_t idx;
    memcpy(&idx, sender, 4);

    wg_build_initiation(&ini, priv, pub, peer_pub, idx, NULL);
    if (send(s, ini.packet, WG_INITIATION_LEN, 0) != WG_INITIATION_LEN) {
        perror("send");
        return 2;
    }

    uint8_t buf[2048];
    ssize_t n = recv(s, buf, sizeof buf, 0);
    if (n < 0) { perror("recv (нет ответа)"); return 1; }

    wg_reply_t r = wg_consume_response(buf, (size_t)n, &ini, peer_pub);
    printf("первый ответ: %ld байт, kind=%d\n", (long)n, (int)r.kind);

    if (r.kind == WG_REPLY_RESPONSE) {
        if (expect_cookie) {
            printf("ОШИБКА: ожидался cookie reply, пришёл handshake response\n");
            return 1;
        }
        printf("РЕЗУЛЬТАТ: handshake response принят\n");
        wg_wipe_initiation(&ini);
        close(s);
        return 0;
    }
    if (r.kind == WG_REPLY_COOKIE && r.has_cookie) {
        printf("cookie reply получен, повторяю с mac2…\n");
        wg_initiation_t ini2;
        wg_build_initiation(&ini2, priv, pub, peer_pub, idx, r.cookie);
        if (send(s, ini2.packet, WG_INITIATION_LEN, 0) != WG_INITIATION_LEN) {
            perror("send retry");
            return 2;
        }
        n = recv(s, buf, sizeof buf, 0);
        if (n < 0) { perror("recv после cookie"); return 1; }
        wg_reply_t r2 = wg_consume_response(buf, (size_t)n, &ini2, peer_pub);
        printf("второй ответ: %ld байт, kind=%d\n", (long)n, (int)r2.kind);
        if (r2.kind == WG_REPLY_RESPONSE) {
            printf("РЕЗУЛЬТАТ: handshake после cookie-retry принят\n");
            wg_wipe_initiation(&ini2);
            wg_wipe_initiation(&ini);
            close(s);
            return 0;
        }
        wg_wipe_initiation(&ini2);
    } else {
        printf("ОШИДАЛСЯ cookie, пришло kind=%d — проверьте режим сервера\n",
               (int)r.kind);
    }

    wg_wipe_initiation(&ini);
    close(s);
    printf("РЕЗУЛЬТАТ: отказ\n");
    return 1;
}
