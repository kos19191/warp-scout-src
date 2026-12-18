# WilyScout Opera (черновая сборка на базе v1.10.51.2)

Изолированный патч `opera.patch`, добавляющий **отдельный выход Opera VPN** для выбранных приложений поверх исходного кода публичного релиза `v1.10.51.2` (`5e8949e5` + `stable51.2.patch` + `system-language.patch` из `4a370a31`).

## Основные параметры

- **Пакет (ставится рядом с обычным WilyScout):** `dev.warpscout.app.tunnel.opera`, название `WilyScout Opera`, `versionCode = 265`, `versionName = 1.10.51.2-opera-draft`, `minSdk = 26`, `targetSdk = 35`.
- **Движок:** чистый Kotlin внутри `:core` (без внешнего Go-бинарника `opera-proxy`, без локального слушающего порта `127.0.0.1`, со строгой проверкой TLS-сертификатов и имени хоста). Протокол SurfEasy v4 (`api2.sec-tunnel.com`) и HTTP/1.1 `CONNECT` соответствуют `Alexey71/opera-proxy` `v1.30.0` (MIT).
- **Корневые сертификаты (TLS):** сначала используется системное хранилище Android/JVM, а при `CertificateException` — встроенный набор из 113 корневых сертификатов Mozilla NSS (`core/src/main/resources/dev/warpscout/core/opera/mozilla-roots.pem`, из `certifi/python-certifi` `2026.11.20`, коммит `bf6a4859116b0cba96673893e394298bbe529b1f`, лицензия `MPL-2.0`, SHA-256 `6a0af4e5c9aeccc396500856e5cd1dcfa23f098c6cf8c76985b9d61ece61c337`). Это нужно для Android 8–13, где отсутствуют новые корни (например, `ISRG Root X2`); проверка цепочки X.509 и имени хоста остаётся строгой (никакого обхода доверия).
- **Роль:** отдельный выход по приложениям (Android 10+ через `ConnectivityManager.getConnectionOwnerUid`), рядом с «Само» / «WARP» / «Второй выход» / своими профилями WG.
- **Транспорт:** по умолчанию API и прокси Opera идут **через WARP** (закрепляются на рукаве `0` через `TunDispatcher.pinAddr`). Переключатель в настройках «Маршруты → Opera VPN» позволяет переключиться на прямое подключение (`VpnService.protect()`). Регионы: `EU` (по умолчанию), `AM`, `AS`.
- **Политика сбоев и утечек (fail-closed):**
  - пока Opera запускается, проверяется или недоступен, очередь держится на паузе — пакеты назначенных приложений придерживаются и **не** возвращаются в WARP;
  - только TCP (IPv4 + IPv6): QUIC (UDP 443) получает `ICMP/ICMPv6 Port Unreachable`, прочий не-DNS UDP отбрасывается;
  - DNS (порт 53) остаётся на WARP;
  - для `CONNECT` из первых байтов TCP без потребления потока извлекается TLS SNI (порт 443 / TLS) или HTTP `Host` (порт 80), иначе используется IP-литерал;
  - назначенные на Opera приложения исключаются из `DpiRelay` и принудительно включаются в `tun` (в режиме «Только выбранные» автоматически расширяется маршрут до `0.0.0.0/0, ::/0`).

## Сборка через GitHub Actions

Запускается вручную (`workflow_dispatch`) через `.github/workflows/android.yml` с параметром `release_tag=opera-draft` (на этой ветке) — вызывается изолированный `.github/workflows/opera-draft.yml`, старые job'ы и удаление релизов не запускаются. Результат загружается в CI-артефакт и неопубликованный черновой релиз `v1.10.51.2-opera-draft`.

## Инкрементальный патч `lan-proxy.patch` (`v269`, отдельный черновик)

Поверх `opera.patch` (сам `opera.patch` и черновик `v265` не изменяются) лежит `lan-proxy.patch`, добавляющий раздачу трафика в LAN / по Wi-Fi на чистом Kotlin (SOCKS5 `CONNECT` + HTTP `CONNECT`/plain + `/` + `/proxy.pac`, QR ISO/IEC 18004 EC-M, учёт клиентов в ОЗУ, отдельный экран `LanShareActivity`, иконка `ic_set_lan` в расширенном режиме), исключение LAN/hotspot-подсетей из default-маршрута `tun0` + `protect()` принятых клиентских сокетов + кнопку самопроверки прокси, настройку **«Не использовать узлы»** (выпадающий мультивыбор + ручной ввод кодов площадок Cloudflare/стран, показ найденных исключённых узлов только при неудаче без них), интеграцию настроек **Opera VPN** внутрь раздела **«Второй выход»** (основной и/или второй выход), а также **автономный TCP-only режим Opera VPN** (без WARP UDP, DNS поверх Opera DoH RFC 8484 на порту 443, защищённый bootstrap DNS без петли в `tun0`) с переключателями в **«Автоматике»** и ручным/автоматическим временным fallback при полном отказе UDP (с возвратом на WARP вручную или при смене сети). Текущая версия: `versionCode = 269`, `versionName = 1.10.51.2-opera-lan-draft`, `BUILD_REV = opera512lan4`.

Запуск отдельной сборки: `workflow_dispatch` → `.github/workflows/android.yml` с `release_tag=opera-lan-draft` (вызывается `.github/workflows/opera-lan-draft.yml`, публикуется в отдельный неопубликованный черновик `v1.10.51.2-opera-lan-draft`, не затрагивая `v1.10.51.2-opera-draft` / ID `485041217`).
