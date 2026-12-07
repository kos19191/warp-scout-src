# Черновик релиза: WilyScout β 1.10.51-beta5 (сборка 101)

**Статус:** черновик (draft), не publicado.  
**Ветка:** `arena/ae646cdf-warp-scout-src`, база `5170e18` (main).  
**Принцип:** ничего из прежнего не удаляется — только добавляется и доводится.

---

## Версия

- `versionCode = 101` (было 100)
- `versionName = 1.10.51-beta5` (было `1.10.51-beta1`)
- `BUILD_REV` — короткий хеш коммита из CI (`GITHUB_SHA`, локально `local`)
- Бета — отдельное приложение `WilyScout β` (`applicationId` с суффиксом `.beta`), рядом с основным, обновляется только из пре-релизов GitHub

---

## Что включено (весь набор изменений бета r4 / v1.10.51-beta4-10.42)

Полный список — в файле `CHANGELOG_BETA_R4.md`. Ключевые блоки:

1. **Сборка и подпись** — пиннированный ключ `debug.keystore` в репозитории, `compileSdk 35`, `targetSdk 35`, один вкус `tunnel`.
2. **Интерфейс и оформление** — переработка `MainActivity`, welcome-экраны, система дизайна (Классический / Премиум / Нежный / Стекло), новые иконки и разметки.
3. **Туннель и VPN-сервис** — MASQUE TCP 443 fallback, `parkedTun`, смена сети без обрыва, сброс зависших соединений, второй выход внутри WARP, защита через `epoch`.
4. **Белые списки** — независимые `whitelistConsider` (по умолчанию `true`) и `whitelistForce`, детект default-deny, скан SNI.
5. **WireGuard «чистый» для AmneziaVPN** — `ConfTarget.WIREGUARD`, исправление TAI64N, скользящее окно повторов RFC 6479, `remac1` для AmneziaWG.
6. **Второй выход и Proton** — `ExitNat`, `InnerUdpChannel`, `AwgChannel`, клиент API Proton (`ProtonApi`), бесплатные серверы Proton Free.
7. **Плоскость данных** — `DataPlane`, `ExitRouting`, `AppExits`/`AppAuto`, `TcpGuard`, `StallDetector`, `DataGate`.
8. **Обход DPI** — `DpiBypass`, `DpiStrategy`, профили шума.
9. **Telegram** — `TelegramMedia` (честная проверка медиа), `MtProxy`, `TgProxies`.
10. **Бэкап и обновления** — `BackupFormat` v2 (полная копия), `Updater` (GitHub API, системная загрузка, прямая загрузка), `UpdateFlow`.
11. **Настройки и состояние** — `ServiceState`, `ServiceSettings`, `TunnelStatusBus`, nuevos fields в `Prefs`.
12. **Тесты** — расширенный `SelfCheck`, новые `DpiChecks`, `ProtonChecks`, `ReconnectChecks`.

---

## Ограничения пользователя (не менять)

- `whitelistConsider = true` по умолчанию
- Кнопка туннелирования как на 8 бете
- Список приложений в карточке
- Не использовать `t-j.ru/full-whitelist/`
- `whitelistConsider ≠ whitelistForce`
- `secondViaWarp = true` по умолчанию, второй выход привязан к `WarpVpnService`
- Чистый WireGuard для AmneziaVPN (`ConfTarget.WIREGUARD`)
- При HTTP 400 WhatsApp сканировать `mmg.whatsapp.net` / `g.whatsapp.net` + страна выхода

---

## Что требует исправления до релиза (приоритет: Vivo V2185A / Android 14)

### 1. MASQUE TCP 443 fallback — не работает
Все 8 Cloudflare endpoints (`162.159.198.1–8:443`) падают с `protocols must contain h2_prior_knowledge or http/1.1: [h2]` и `Socket closed`. Fallback не поднимает туннель, только задерживает отказ на 25 секунд.

**Рекомендация:** не вызывать `tryMasqueFallback()` автоматически при `whitelistStatus == UNCLEAR && whitelistConsider`. Оставить только ручной `whitelistForce` (пользователь сам включает, осознавая риск).

### 2. Пустой ответ сервера на handshake — не попадает в лог
`ArrayIndexOutOfBoundsException` (`src.length=0, dst.length=32`) при парсинге пустого ответа. Приложение закрывается без записи stack trace.

**Требуется:** проверка `packet.size < 32` перед парсингом в `core/wg/Wg.kt` / `core/tunnel/DataPlane.kt`, запись в `CrashLog.note` / `TunnelDebug.error`.

### 3. Какой лог снимать для stack trace
Лог приложения **в точный момент нажатия на поле** (и смахания шторки уведомлений). Экспорт через «Журнал» + системный `adb logcat` вокруг времени нажатия. Искать: `ArrayIndexOutOfBoundsException`, `src.length=0`, `dst.length=32`, `подъём сорвался`, `handshake не прошёл`, `MASQUE: ни один endpoint не ответил`.

---

## Рекомендация пользователю (пока бета не исправлена)

- Откат на `v1.10.51-beta2-r4` (рабочая сборка)
- Выключить MASQUE TCP
- Не тапать во время подбора точки
- Чистая переустановка (не поверх beta2-r4)
- Снять новый лог в момент нажатия на поле

---

## Чек-лист перед публикацией черновика

- [ ] `versionCode` увеличен (101)
- [ ] `versionName` обновлён (`1.10.51-beta5`)
- [ ] README содержит раздел «Что нового в 1.10.51 (бета 5.0, черновик)»
- [ ] `CHANGELOG_BETA_R4.md` сохранён в репозитории
- [ ] Никакие существующие файлы не удалены
- [ ] Произведен `git diff` для проверки изменений

---

*Черновик подготовлен на основе рабочей копии ветки `arena/ae646cdf-warp-scout-src`. Окончательная версия и дата релиза — по решению автора.*