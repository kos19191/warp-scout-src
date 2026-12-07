# Изменения в бете v1.10.51-beta4-10.42 (r4, «51 релизный черновик»)

Описано всё, что есть в текущей рабочей копии ветки `arena/ae646cdf-warp-scout-src` (база — единственный коммит `main` `5170e18`) по сравнению с базой, т.е. весь набор изменений бета-сборки r4 / build `10.42` направления 1.10.51. В репозитории нет тега `v1.10.51-beta2` и коммита `83567927...` локально, поэтому список собран по diff рабочего дерева (73 изменённых + 167 новых файлов, ≈26 000 добавленных и ≈2 300 удалённых строк кода, не считая ресурсов).

Примечание к версии: в `app/build.gradle.kts` `versionName = "1.10.51-beta1"`, реальный номер сборки (`-10.42`) и короткий хеш коммита ставятся CI через `BUILD_REV` (`GITHUB_SHA`). Бета — отдельное приложение `WilyScout β` (`applicationId` с суффиксом `.beta`), рядом с основным, обновляется только из пре-релизов.

---

## 1. Версия, подпись и сборка

**`app/build.gradle.kts`**
- `compileSdk = 35`, `minSdk = 26`, `targetSdk = 35`, `versionCode = 100`, `versionName = "1.10.51-beta1"`.
- `BUILD_REV` — короткий хеш коммита из CI (`GITHUB_SHA`, локально `local`), по которому в журнале видно какая именно сборка стоит. Комментарий: с 1.10.41 каждая сборка для телефона получает новый номер версии; пересборка с тем же номером до телефона не доходит.
- `BETA` — флаг бета-сборки ( `-beta` в версии).
- Один вкус `tunnel` — приложение называется `WilyScout` (ранее `WarpScout`; вторая сборка `scout` удалена, тот же вид — тумблером «Расширенный режим» внизу экрана). Идентификатор `dev.warpscout.app.tunnel`, ключ тот же → `WilyScout` ставится поверх `WarpScout` (tunnel) как обновление без потери настроек.
- **Пиннированная подпись**: ключ `debug.keystore` лежит в репозитории (`signingConfigs.pinned`), пароли по умолчанию `warpscout` (переопределяются через `WARPSCOUT_*` env). Раньше ключ кешировался в GitHub Actions и истёк через неделю без сборок — обновление «поверх» ломалось ("Приложение не установлено"). Теперь подпись не зависит от кеша ираннера.
- release использует `release.keystore` по env-переменным или откат на debug-ключ.
- `lint.abortOnError = false`, упаковка исключает META-INF-сертификаты старых версий.

**`.github/workflows/android.yml`** — обновлён под pinned-ключ и бета-выпуск (≈347/+60 строк).

---

## 2. Интерфейс и оформление (переработка UI)

**`MainActivity.kt`** — почти полностью переписана (+6472 строк): welcome-экраны, переключатели автоматики, SafeMode (`SafeMode.showReport` для крашей при запуске), `runCatching` вокруг UI (`onResume`/`showPage`), список приложений в карточке, настройки оформления, второй выход, DPI, Telegram-прокси, бэкап, обновления.

**`activity_main.xml`** (+2033 строк) — новая разметка главного экрана.

**Новые экраны и панели (все Untracked):**
- `WelcomeScreens.kt` — начальные экраны (бета, с 1.10.44-beta6): страница 1 «какие приложения пускать через туннель» (список с поиском, preset `WelcomeApps.preset`, «Сохранить»/«Пропустить»), страница 2 «второй выход» («Настроить»/«Свой сервер — .conf»/«Пропустить»). Окно во весь экран поверх главного, кнопки внизу вне прокрутки, «Назад» — со второй на первую, с первой закрывает.
- `Design.kt` — система оформления: `CLASSIC`, `PREMIUM` (по умолчанию), `SOFT` (6 пастельных тонов: лаванда, мятный, персиковый, небесный, розовый, ванильный), `GLASS` (5 неоновых: кибер, аврора, закат, фиолетовый, кислотный). Выбор в «Настройки → Оформление»: Дизайн / Цвет / Тема (светлая/тёмная). Кнопка-кольцо, карточка маршрута, значки вкладок.
- `DesignBackdrop.kt`, `PremiumBackdrop.kt`, `PremiumOrb.kt`, `PowerOrbView.kt`, `OrbPainters.kt` — фон и кнопка-кольцо новых дизайнов.
- `RouteScreen.kt`, `RouteMapView.kt` — экран «Маршрут» с анимированной схемой.
- `SettingsAccordion.kt` — аккордеон настроек.
- `DpiStrategyPanel.kt`, `TelegramProxyPanel.kt` — панели обхода DPI и прокси Telegram.
- `SecondRoutes.kt`, `SecondProton.kt` — настройка второго выхода и выбора Proton-сервера.
- `UpdateFlow.kt`, `Updater.kt` — загрузка обновлений (см. раздел 10).
- `Backup.kt` (изменён) — резервное копирование.
- `Availability.kt`, `Browsers.kt`, `CellularNetwork.kt`, `DefaultApps.kt`, `DnsBook.kt`, `DpiCheck.kt`, `EndpointMemory.kt`, `ForeignVpn.kt`, `NetIdentity.kt`, `NoiseMemory.kt`, `SiteMemory.kt`, `SystemBars.kt`, `TelegramChoiceMemory.kt`, `TgProxies.kt`.

**Новые ресурсы:**
- Разметка: `dialog_welcome.xml`, `item_app_row.xml`, `item_backup_row.xml`, `item_exit_button.xml`, `layout_simple.xml`, `screen_route.xml`, `sheet_apps.xml`, `sheet_backup.xml`.
- Иконки: `ic_fox_logo` (все dpi, новые), `ic_fox_shield` / `ic_fox_shield_mono` (изменены), `ic_back`, `ic_byp_avail/dpi/tg`, `ic_cards`, `ic_chevron_down/right`, `ic_nav_bypass/home/log/routes/scan/settings`, `ic_pencil`, `ic_play`, `ic_power`, `ic_rescan`, `ic_route`, `ic_server`, `ic_set_auto/backup/conn/export/reset/theme`, `ic_tone_check`, `ic_update`, `ic_tile_tunnel.xml` (изменён).
- Цвета/темы: `colors_designs.xml`, `themes_designs.xml`, `values-night/colors_designs.xml`, `values-night/bools.xml`, `values/attrs.xml`, `values/bools.xml`, `values/colors.xml` (изменён), `values-night/colors.xml` (изменён), `values/dimens.xml` (изменён), `values/strings.xml` (изменён, +794/−86), `values/styles.xml` (изменён), `values/themes.xml` (изменён), `color/ws_button_bg/text`, `color/prem_button_bg/text`, `drawable/bg_orb_ripple.xml`, `bg_pill.xml`.
- `docs/warpscout-icon.png`, `warpscout-icon-small.png`, `warpscout-icon-mono.png`, `warpscout-icon-mono-small.png`, `docs/warpscout-logo.png` — новые иконки/логотипы.

---

## 3. Туннель и VPN-сервис (`WarpVpnService.kt`)

Самый большой файл (+5821/−277 строк, итого 7058 строк). Ключевое для диагностики Vivo V2185A.

- **MASQUE TCP 443 fallback** — `tryMasqueFallback()`: при неудачном UDP-handshake на мёртвой точке (или сразу при `whitelistForce` / `whitelistConsider` + статус `UNCLEAR`) переключается на WireGuard-over-TLS с whitelisted SNI (доноры гаджетов из `SelfstealSniPool`). TCP-канал через `protect()`, чтобы не замыкаться в туннеле. `maxAttempts = 16`. Настоящий канал считается рабочим только после handshake + проверки данных.
- **Рукопожатие**: `DatagramSocket` с `soTimeout = 1500`, `protect()`, connect к endpoint. `CountDownLatch(1)` на `onTunnelUp` — «туннель работает» объявляется только после ответа через туннель, а не после рукопожатия (регрессия 22.11: «вверх 5542, вниз 0»).
- **Пустой ответ сервера на handshake** — потенциальный `ArrayIndexOutOfBoundsException` (`src.length=0, dst.length=32`) при парсинге; не попадает в лог («падений не зафиксировано»), нужен лог в момент нажатия на поле.
- **`parkedTun` / `closeParkedTun`** — при новом tun предыдущий закрывается («на месте», сеть VPN та же, с 1.10.50-beta1).
- **Смена сети без обрыва VPN** — прежний туннель живёт, пока не поднят новый; Android переводит маршруты «на месте». Если новый не открылся за 20 с — прежний закрывается.
- **Сброс зависших соединений** (`resetStaleConnections`) — после переподключения TCP RST от имени сервера, чтобы Telegram и прочие сразу открыли новые соединения вместо десятков секунд ожидания.
- **Второй выход внутри WARP** (`secondViaWarp = true` по умолчанию) — провайдер видит только WARP; «голый» WireGuard до сервера в России часто режется.
- **Обход DPI в туннеле** (`dpiSetup`/`buildDpiRelay`) — YouTube, X, Discord напрямую с приёмом где помогло.
- **Выход по приложениям** (`AppExit`, `buildAppExits`) и автовыбор (`AppAuto`, `appAutoAfterLink`).
- **Telegram через второй выход** — проверка медиа, вопрос «Переключить»/«Оставить» (суток на сеть), `applyTelegramRoute`.
- **Наблюдатели**: `TunnelState`, `TunnelDebug`, `watchTraffic`, `linkAlive`, `startLinkCheck`, `StallDetector` (заморозка данных), `dataGate` (проверка, идут ли данные через туннель).
- **Безопасность_epochs**: `myEpoch` — старая сессия не трогает текущую после замены попытки; сокет закрыт другой попыткой → молча уступает, не роняет процесс (журнал 24.11 08:23:22, поток `warpscout-net-restart`).
- **`CrashLog.note`** — запись сбоя подъёма без падения (стек 2500 символов).

---

## 4. Белые списки (режим default-deny / ТСПУ)

**`AutoTuner.kt`** (+574/−72):
- `TuningSpec` приобрёл `whitelistForce`, `whitelistConsider` (по умолчанию `true` в Prefs, но `false` в TuningSpec по умолчанию — берутся из Prefs), `whitelistWorkingSni`, `tunnelPriority`, `seekAbroad`, `dataProbe`, `sustainTop`/`sustainMs`, `verifyTop`, `cachedStart.queue`/`queueJunk`, `excludeJunk`.
- `whitelistMode = whitelistForce || (whitelistConsider && (isWhitelist || (UNCLEAR && !udpCloudflareOk)))` — независимые переключатели `whitelistConsider` ≠ `whitelistForce` (с 1.10.51-beta1).
- При `whitelistMode`: UDP к Cloudflare режется, переход на MASQUE TCP 443 с whitelisted SNI (доноры гаджетов / Selfsteal).
- Быстрый старт требует минимум 2 годных точки (лучшая + запасная), иначе полный подбор.
- Долгая проверка данных (`sustainTop = 4`, `sustainMs`) — идут ли данные через полторы секунды; профили шума, на которых данные встают, попадают в `NoiseMemory` и больше не проверяются.
- Победитель — из годных (`Candidate.usable`), иначе прежний конфиг и очередь не трогаются.

**Новые файлы:**
- `WhitelistDetector.kt` — детекция белых списков (ACTIVE / UNCLEAR / INACTIVE / NETWORK_DOWN).
- `WhitelistScanner.kt` — скан рабочих SNI-доменов белого списка оператора.
- `SelfstealSniPool.kt`, `SniSource.kt`, `SniSettings.kt` — доноры гаджетов и настройки SNI.
- `NoiseMemory.kt`, `EndpointMemory.kt`, `SiteMemory.kt` — память шума/точек/сайтов по сети.

**`Prefs.kt`** (+930/−44): `whitelistConsider` (default `true`), `whitelistForce`, `whitelistWorkingSni`, `whitelistStatus`, `whitelistScanAt`, `dnsServers()` через `DnsBook`, `routeParts()`, `routesNote()`, `availabilityChecks()`, `tunnelPriority`, `secondViaWarp` (default `true`), welcome-метка, профиль шума `chrome`.

---

## 5. WireGuard «чистый» для AmneziaVPN (`ConfTarget.WIREGUARD`)

**`ConfTarget.kt`** (`SplitRoutes`, +159 строк): `withDns()` — /32 (/128) к DNS в раздельном режиме (с августа 2026 оператор подменяет ответы DNS); `missing()` / `withExtra()` — недостающие подсети из `extra` (YouTube и т.п.); `union()` — маршруты из частей; `excludeHosts()` — подсеть без адреса (замер через Москву, Telegram через второй выход).

**`Wg.kt`** (+127/−21):
- `tai64n()` — стандартная TAI64N (младшим байтом вперёд исправлено на старший вперёд, 2^62+10, наносекунды); раньше метка прокручивалась каждые 256 с и rekey отвергался как повтор (свой сервер второго выхода переставал пересогласовываться через несколько минут; WARP метку не проверяет).
- `freshTai64n()` — монотонная метка на процесс (следующая строго больше прошлой).
- `ReplayWindow` (RFC 6479, 2048 номеров, кольцо 64 слов) — опоздавшие пакеты больше не отбрасываются, только повторы и старше 2048; медиа Telegram не тормозит.
- `remac1()` — пересчёт mac1 рукопожатия после замены типа сообщения (AmneziaWG: H1 инициация, H2 ответ).

**Новые файлы:**
- `AmneziaKey.kt` — декодер ключа AmneziaVPN `vpn://...` (qCompress+zlib+base64url) → конфиг WireGuard/AmneziaWG для второго выхода; поддерживает только AmneziaWG и WireGuard (XRay/Shadowsocks/OpenVPN переносят соединения, а не пакеты).
- `AwgObf.kt`, `AwgChannel.kt` (в SecondExit.kt) — AmneziaWG 1.0/1.5/2/3 (3.1): свои типы пакетов H1–H4, S1–S4, Jc шум, подписи I1–I5, HeaderProtectionKey (ChaCha20 заголовка), RandomTrailers; `remac1` после смены типа.
- `TunnelRoutes.kt` — сборка маршрутов туннеля (0–3 режимы, браузер, приложения, видео YouTube).

---

## 6. Второй выход и Proton

**Новые файлы:**
- `SecondExit.kt` — `PacketMath` (контрольные суммы IP/TCP/UDP/ICMPv6), `ExitNat` (подмена адреса tun↔второй конфиг), `InnerUdpChannel` (второй туннель внутри основного WARP), `TapPacketOut`, `NatPacketIn/Out`, `Icmp6Reject` (отказ по IPv6 если у второго сервера нет IPv6), `AwgChannel` (AmneziaWG поверх второго выхода).
- `ProtonApi.kt` — полный клиент API Proton VPN (как приложение Proton для Android): SRP-вход, 2FA (TOTP), проверка «я не робот» (human verification, hvToken/hvMethods), режим без аккаунта (`withoutAccount`), бесплатные серверы (`freeServers`, `parseLogicals`), регистрация постоянного ключа WireGuard на год (`registerKey`, `Certificate`), обходной путь через посредников Proton по TXT через DoH (`ProtonAlt`, `sendPinned`), fallback-сервис `ProtonService` (`warp-api.cfd`, `api-proton.workers.dev`), `ProtonDevice` (кадр защиты), `ProtonChoice` (страны по удалённости от России, выбор сервера).
- `ProtonConnect.kt`, `SecondProton.kt`, `SecondRetry.kt`, `SecondDefaults.kt` — подключение, автопоиск серверов Proton Free, повторные круги, настройки по умолчанию.
- `ProtonFree.kt` — список бесплатных серверов Proton (`NEAR` — близкие к России).

---

## 7. Плоскость данных и маршрутизация

**Новые/изменённые:**
- `DataPlane.kt` (+294/−48) — передача пакетов tun↔канал, handshake latch, `onFatal`, `onTunnelUp`, статистика.
- `ExitRouting.kt` (+214/−4) — маршрутизация между выходами.
- `AppExits.kt` — выход по приложениям (WARP / второй выход / Само).
- `AppAuto.kt` — автовыбор выхода для приложений с «Само».
- `DataGate.kt`, `DataProbe.kt` — проверка, идут ли данные через туннель.
- `TcpChannel.kt`, `TcpGuard.kt` — TCP-канал и сброс зависших потоков (реактивный сброс `onReactive`).
- `WgOverTcp.kt` — WireGuard поверх TCP.
- `StallDetector.kt` (+42) — детект замораживания данных.
- `TunnelAutoStart.kt`, `TunnelLastConfig.kt` — автозапуск и последняя конфигурация.

---

## 8. Обход DPI

**Новые файлы:**
- `DpiBypass.kt` — `DpiService` (YouTube, X, Discord), `DpiFamily` (страница/видео/картинки), `DpiPlan` (группа сайтов → приём), версии плана `v2:` (с beta4), `AUTO`/`OFF`/`INHERIT`.
- `DpiStrategy.kt`, `DpiProbe.kt`, `DpiRelay.kt`, `DpiDesync.kt` — стратегии, проверка, релей, десинхронизация.
- `TcpPacket.kt`, `TlsHello.kt`, `TrickSender.kt` — приёмы обхода.
- `JunkLibrary.kt` (+99), `ChromeQuic.kt`, `SniSource.kt` — профили шума (в т.ч. «как Chrome»).
- Тесты: `DpiChecks.kt`, `DpiRelayChecks.kt`, `DpiStrategyChecks.kt`.

---

## 9. Telegram

**Новые файлы:**
- `TelegramMedia.kt` — честная проверка медиа Telegram: загрузка начала APK (до 256 КБ, до 6 с) с серверов Telegram, вывод OK / SLOW / STALL / FAIL / NOT_TELEGRAM, FakeIP `198.18.0.0/15` (только для отдельной проверки через роутер, не для туннеля), сети Telegram `NETS_V4`, проверка сертификата (SAN), `TLS` коннектор.
- `MtProxy.kt`, `MtProxyChecker.kt`, `TgProxies.kt`, `TelegramChoice.kt`, `TelegramChoiceMemory.kt`, `TelegramProxyPanel.kt` — MTProto-прокси, выбор, память, панель.
- `Fake-TP MTProto-прокси для Telegram` (указано в сессии для desktop, в ядре — через TelegramMedia/MtProxy).

---

## 10. Бэкап и обновления

**Бэкап:**
- `Backup.kt` (изменён, +415/−58), `BackupFormat.kt` (новый) — формат v2 (полная копия): основные настройки + `p:` другие файлы SharedPreferences + `vault:` секреты хранилища ключей + `file:` файлы `files/` + служебные `#` строки (format, when, why, app, skipped). Старые версии читают новую копию (пропускают неизвестные строки). Раньше в копию попадали только основные настройки — теперь и тройки точек, память точек, ответы про Telegram, кеш подбора, конфиг автоподъёма, списки, DNS, ключ аккаунта.

**Обновления:**
- `Updater.kt` (новый) — проверка через GitHub API (`releases/latest`, для беты `releases?per_page=30` с фильтром `-beta`, запасной путь `releases.atom` без API из-за лимита 60 запросов/час на адрес), скачивание системной загрузкой Android (`DownloadManager`) в «Загрузки» с уведомлением, прямая загрузка (`downloadDirect`) через MediaStore с докачкой (Range) и проверкой SHA256SUMS.txt, ставка пользователем нажатием на файл (нет разрешения «Установка приложений»), `defaultIsVpn`/`bypassNetwork` для загрузки мимо туннеля, `removeStale` (уборка вставших загрузок 1.10.38–1.10.39).
- `UpdateFlow.kt` (новый) — загрузка на весь процесс: повторное нажатие показывает статус; системная загрузка без байта 30 с (или без прироста 45 с) убирается и качает приложение сначала через туннель, потом мимо туннеля, потом предлагает браузер; итог в журнал со статусом и причиной.

---

## 11. Настройки и состояние

- `ServiceState.kt` (+375) — модель состояния туннеля для интерфейса (двухпроцессная архитектура: сервис в `:vpn`, интерфейс читает снимок JSON из файла): `up`, `phase` (IDLE/STARTING/UP/RECONNECTING/NO_NETWORK/FAILED), `wanted`, `stoppedByUser`, `second` (OFF/STARTING/UP/FAILED), `secondPeer`, `tgMedia`, `tgSecond`, `tgAsk`, скорость (`SPEED_OK/FROZEN/FAIL/BYPASS`), проверка связи (`LINK_OK/FAIL/BYPASS`), HandshakeAttempts, probe, marks.
- `TunnelStatusBus.kt` (+103/−20), `ServiceSettingsStore.kt` — шина и хранилище снимка `ServiceSettings` (один писатель интерфейса, сервис читает файл при каждом подъёме, без кеша между процессами).
- `ServiceSettings` — второй выход, cidrs, appsMode/Selected, failover, backup/backupMobile, listWifi/listMobile, autoStart/linkReconnect/speedAuto/freezeReconnect, dnsInTunnel, secondViaWarp (`true` по умолчанию), secondPeers (Proton Free), routes/routesNote, abroadSearch, tgSecond, appExits, appAuto, dpiBypass/Plans/Strategy/Overrides/Custom, whitelistConsider/Force/WorkingSni/Status, tunnelPriority.

---

## 12. Сети, DNS, доступность

**Новые файлы:**
- `NetIdentity.kt`, `CellularNetwork.kt`, `ForeignVpn.kt` — идентификация сети и чужой VPN.
- `DnsBook.kt` — адреса выбранного DNS (найденные по имени + запасные).
- `EndpointPool.kt` (+26/−6) — пул endpoint'ов.
- `Probers.kt` (+391/−22), `HttpChecks.kt` (+113/−10) — пробы и проверки ресурсов.
- `ExitCheck.kt`, `ExitSite.kt` — определение страны/города выхода (`isRussian`, `isAbroad`, `describe`, `city`).
- `SmartDnsCheck.kt`, `SpeedTest.kt`, `CfTrace.kt`, `DownloadRules.kt` — проверка DNS, замер скорости (полный замер показывает реальную скорость, короткий 512-КБ занижает в 2–6 раз), правила докачки, trace Cloudflare.
- `Availability.kt` — доступность сервисов.
- `CleanNetwork.kt`, `Engine.kt`, `TuneWorker.kt`, `TuningCache.kt` — очистка сети, движок подбора, рабочий поток, кэш настройки.

---

## 13. Списки приложений и сайтов

**Новые файлы:**
- `AllowLists.kt` (+82), `AllowListPlanner.kt` (+27/−3) — списки для маршрутизации.
- `AppServices.kt` — сети известных сервисов (YouTube, Telegram, Instagram и т.п.) для добавки к маршрутам выбранных приложений.
- `ProtonFree.kt` — бесплатные серверы Proton.
- `SiteList.kt` — свои сайты.
- `WhitelistDetector.kt`, `WhitelistScanner.kt` — детект и скан белых списков (см. раздел 4).

---

## 14. Ресурсы (strings, colors, themes, icons, layouts)

Подробно в разделе 2. Ключевые изменённые: `strings.xml` (строки белых списков, второго выхода, дизайна, обновлений, бэкапа, DPI, Telegram), `colors.xml`/`themes.xml`/`styles.xml`, новые `colors_designs.xml`/`themes_designs.xml`, новые иконки и разметки.

---

## 15. CLI и инструменты

- `cli/src/main/kotlin/.../Main.kt` (+24/−2) — консольный интерфейс.
- `tools/android_stub_check.py` (+19/−6), `tools/fake_warp_endpoint.py` (+14/−1) — стабы и эмулятор endpoint'а WARP.
- `tools/design_palettes.py` (новый) — палитры дизайнов.
- `design/` (новый) — макет оформления (mockup: HTML/JS/CSS, шрифты Roboto, fox.png, preview-soft-glass.jpg, serve.py, README.md).

---

## 16. Тесты (ядро, без Android)

- `SelfCheck.kt` (+3355/−47) — существенно расширенная самопроверка.
- `QuicMaskForTest.kt` (+105/−24).
- Новые: `DpiChecks.kt`, `DpiRelayChecks.kt`, `DpiStrategyChecks.kt`, `MtProxyChecks.kt`, `ProtonChecks.kt`, `ReconnectChecks.kt`.

---

## 17. Известные проблемы бета r4 (контекст диагностики Vivo V2185A / Android 14)

1. **MASQUE TCP fallback сломан** — все 8 Cloudflare endpoints (`162.159.198.1–8:443`) падают с `protocols must contain h2_prior_knowledge or http/1.1: [h2]` и `Socket closed`; fallback не работает, только задерживает отказ на 25 с. Приложение закрывается на тап и на шторку уведомлений — вероятно комбинация сломанного MASQUE TCP + агрессивного энергосбережения Vivo (Funtouch OS) + установка поверх beta2-r4 без чистой переустановки.
2. **`ArrayIndexOutOfBoundsException` (`src.length=0, dst.length=32`)** при парсинге пустого ответа сервера на handshake — не попадает в лог («падений не зафиксировано»).
3. Рекомендация пользователю: откат на beta2-r4 (работает), выключить MASQUE TCP, не тапать во время подбора точки, чистая переустановка (не поверх beta2-r4), снять новый лог **в момент нажатия на поле** для stack trace.

### Какой лог нужно снять для stack trace
- Лог приложения **в точный момент нажатия на поле** (и в момент смахания шторки уведомлений), пока экран ещё «жив» — авария сама по себе в лог не попадает («падений не зафиксировано»).
- В логе искать: `ArrayIndexOutOfBoundsException`, `src.length=0`, `dst.length=32`, `подъём сорвался`, `handshake не прошёл`, `MASQUE: ни один endpoint не ответил`, `сокет не отправляет пакеты`, `туннель закрыт`.
- Экспорт через «Журнал» в приложении + системный logcat (`adb logcat`) вокруг времени нажатия, чтобы 잡нуть полный стек краша/ANR.

---

Файл составлен по рабочему дереву ветки `arena/ae646cdf-warp-scout-src` (база `5170e18`); не коммитить в репозиторий без отдельного согласия — это справочный документ диагностики, а не исходный код.