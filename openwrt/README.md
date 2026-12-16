# WilyScout для OpenWrt (MVP)

Нативный демон `wilyscoutd` для роутера: подбор точек входа Cloudflare WARP
настоящим WireGuard-handshake, подъём ядревого туннеля, проверки связи и
веб-панель — без JVM и без внешних зависимостей кроме `wg`/`ip`/`curl`.

**Установка на роутер — пошагово в [INSTALL.md](INSTALL.md)** (откуда
скачать, сборка `.ipk` через OpenWrt SDK — для Windows через WSL2 —
установка, первый запуск).

Тот же подход, что в Android/десктопном клиенте, но на C:

| Возможность | Реализация |
|---|---|
| WireGuard handshake (initiation/response/cookie) | `src/wg.{h,c}` + собственный BLAKE2s + Monocypher (X25519, XChaCha20-Poly1305) |
| Подбор точек (14 подсетей × октеты × 52 порта) | `src/scan.{h,c}` — poll, до 64 сокетов, ICMP «закрыт» vs тишина |
| Конфиг WARP-аккаунта | `src/keys.c` — зеркала `warp-api.cfd` → кеш → ручной ключ |
| Туннель | `src/tunnel.c` — `wg set`/`ip`, обход точки `/32` через шлюз WAN, полный туннель `0.0.0.0/1+128.0.0.0/1`, DNS через dnsmasq |
| Watchdog и failover | handshake старше 240 c → переотправка, старше 420 c → другая точка, все молчат → пауза 5 мин |
| Проверки связи | `src/checks.c` — cdn-cgi/trace (warp/регион/ip), 8 сайтов, сверка DNS DoH |
| Веб-панель | `src/httpd.c` + `www/index.html` (встраивается в бинарь), JSON API, токен |

## Структура

```
openwrt/
├── Makefile              # пакет для OpenWrt SDK
├── files/
│   ├── wilyscout.init    # procd-скрипт
│   └── wilyscout.config  # /etc/config/wilyscout
├── src/                  # демон и тесты (make -C src)
├── tests/                # test_unit, test_probe, test_scan, run_tests.sh
├── third_party/monocypher# крипто-примитивы (CC0)
├── tools/                # embed_www.py
└── www/index.html        # панель (исходник для встраивания)
```

## Сборка

**Локально (отладка):**

```sh
make -C src all
sh tests/run_tests.sh          # юнит + интеграция против фейкового сервера
```

**Пакет для OpenWrt** (из дерева SDK с этим пакетом в `package/`):

```sh
make package/wilyscout/compile V=s
```

Зависимости: `kmod-wireguard`, `wireguard-tools`, `curl`, `ip`, `ca-bundle`.

## Запуск в dry-run (ничего не применяется)

```sh
cat > /tmp/wsc <<'EOF'
config wilyscout 'main'
	option dry_run '1'
	option pool_mode 'explicit'
	option endpoints '127.0.0.1:34577'
	option panel_bind '127.0.0.1'
	option panel_port '18088'
	option private_key '<base64>'
EOF
./src/wilyscoutd -c /tmp/wsc -f -s
# панель: http://127.0.0.1:18088/
```

Полный прогон с фейковым WARP-сервером — в `tools/fake_warp_endpoint.py`.

## На роутере

1. Установить пакет, включить службу `wilyscout` (procd поднимает сам).
2. Открыть LuCI → **Сервисы → WilyScout** (`http://<роутер>/`).
3. «Подключить»: демон возьмёт ключи (зеркала/кеш/ручной), если нужно —
   пройдёт подбор точек и поднимет туннель. Панель покажет handshake,
   трафик, exit IP и проверки.
4. При потере handshake — авто-переотправка и failover; «Отключить»
   возвращает роутер в исходное состояние (маршруты, DNS, интерфейс).

Опции также правятся файлом `/etc/config/wilyscout` (UCI) или из панели
(«Настройки»).

## Отличия от приложения

- Мусорные пакеты AWG-обхода не шлются: скан идёт под профиль `none`
  (ядро и принимает только настоящие инициации).
- Проверки идут последовательно (curl), не параллельно.
- `enabled` хранится в конфиге: панель «Отключить» ставит `0`,
  служба при этом остаётся запущенной.
