package dev.warpscout.app

/**
 * Английские переводы строк, собранных в коде (с 1.10.52): статусы туннеля, строки журнала,
 * подсказки. Строки ресурсов сюда не входят — их переводит система по `values-en`.
 *
 * Два вида записей:
 *  - точные: «строка целиком» → перевод ([fillExact]);
 *  - шаблоны для строк с подстановками («точка $ep не ответила»): массив
 *    `[ru0, en0, ru1, en1, …, ruK, enK]` (всегда чётной длины), где ru-сегменты — неизменные
 *    части строки между переменными. Совпадение: строка начинается с ru0, затем по порядку
 *    содержит ru1…ruK; куски между ними — значения переменных — переносятся в перевод между
 *    en-сегментами. Если исходная строка кончается переменной, последняя пара — пустые строки
 *    («», «»), и хвост дописывается после enK.
 *
 * Неизвестная строка возвращается на русском: лучше честный оригинал, чем пустое место.
 */
object EnStrings {

    fun of(ru: String): String {
        if (ru.isEmpty()) return ru
        exact[ru]?.let { return it }
        val buckets = templateBuckets
        buckets[ru.take(PREFIX)]?.let { list ->
            for (t in list) matchOne(t, ru)?.let { return it }
        }
        // Шаблоны с коротким или пустым началом проверяем всегда.
        buckets[""]?.let { list ->
            for (t in list) matchOne(t, ru)?.let { return it }
        }
        return ru
    }

    /** Совпадение строки с шаблоном; null — не совпала. См. формат в шапке файла. */
    private fun matchOne(t: Array<String>, s: String): String? {
        if (!s.startsWith(t[0])) return null
        var pos = t[0].length
        val vars = ArrayList<String>((t.size / 2).coerceAtLeast(1))
        var i = 2
        while (i < t.size) {
            val seg = t[i]
            if (seg.isEmpty()) {
                // Последняя пара пустая: строка кончается переменной — забираем весь хвост.
                if (i == t.size - 2) {
                    vars += s.substring(pos)
                    pos = s.length
                }
                i += 2
                continue
            }
            val idx = s.indexOf(seg, pos)
            if (idx < 0) return null
            vars += s.substring(pos, idx)
            pos = idx + seg.length
            i += 2
        }
        if (pos < s.length) return null  // непредусмотренный хвост — не наш шаблон
        val sb = StringBuilder(s.length + 16)
        sb.append(t[1])
        var v = 0
        var j = 2
        while (j < t.size) {
            if (v < vars.size) sb.append(vars[v++])
            sb.append(t[j + 1])
            j += 2
        }
        if (v < vars.size) sb.append(vars[v])
        return sb.toString()
    }

    // Длина префикса-корзины для шаблонов; у шаблонов с более коротким началом — общая корзина "".
    private const val PREFIX = 6

    private val exact: Map<String, String> by lazy {
        HashMap<String, String>(4096).also { fillExact(it) }
    }

    private val templateBuckets: Map<String, List<Array<String>>> by lazy {
        val byPrefix = HashMap<String, MutableList<Array<String>>>()
        for (t in templates) {
            require(t.size % 2 == 0 && t.size >= 4) { "шаблон нечётной длины: ${t[0]}" }
            val key = if (t[0].length >= PREFIX) t[0].take(PREFIX) else ""
            byPrefix.getOrPut(key) { ArrayList() }.add(t)
        }
        byPrefix
    }

    private fun fillExact(m: MutableMap<String, String>) {
        // Точные строки (без подстановок) — сгенерировано по карте переводов (1.10.52).
        fillExact1(m)
        fillExact2(m)
        fillExact3(m)
        fillExact4(m)
    }

    private fun fillExact1(m: MutableMap<String, String>) {
        m["идёт подбор — проверка через туннель сейчас невозможна"] = "scan in progress — the through-tunnel check is impossible right now"
        m["не настроен"] = "not configured"
        m["страна любая"] = "any country"
        m[" (выключен)"] = " (off)"
        m["свой сервер"] = "own server"
        m["Внутри:"] = "Inside:"
        m["Это копия старого формата: в ней только основные настройки. Тройки точек (резервная точка), память точек, ответы про Telegram, конфиг для автоподъёма, скачанные списки и ключ аккаунта в неё не попадали. Чтобы перенести всё, сохраните копию заново в обновлённом приложении."] = "This is an old-format copy: it holds only the main settings. Top-three endpoints (backup endpoint), endpoint memory, Telegram answers, the auto-start config, downloaded lists and the account key were not included. To transfer everything, save a copy again in the updated app."
        m["• тройки точек: нет (подбора ещё не было)"] = "• top-three endpoints: none (no scan yet)"
        m["• тройки точек: старше недели — после восстановления нужен новый подбор"] = "• top-three endpoints: older than a week — a new scan is needed after restore"
        m["• память точек, площадок и ответов про Telegram: "] = "• memory of endpoints, sites and Telegram answers: "
        m["есть"] = "present"
        m["пусто"] = "empty"
        m["• скачанные списки сайтов: "] = "• downloaded site lists: "
        m["нет"] = "none"
        m["• конфиг для автоподъёма: "] = "• config for auto-start: "
        m["• ключ аккаунта WARP: "] = "• WARP account key: "
        m["оператор неизвестен"] = "operator unknown"
        m["мусор: 4 / 40 / 70 → 6 / 10 / 50 (новый совет генератора; сменить — «Настройки → Мусор»)"] = "junk: 4 / 40 / 70 → 6 / 10 / 50 (new generator advice; change in \"Settings → Junk\")"
        m["маршруты: списки включены впервые — отмечаю Russia all"] = "routes: lists enabled for the first time — ticking Russia all"
        m["основной выход Proton VPN: весь трафик напрямую"] = "main exit Proton VPN: all traffic direct"
        m["сайты не из списков"] = "sites not from lists"
        m["а не мимо туннеля"] = "not past the tunnel"
        m["свой"] = "own"
        m["основной выход Proton VPN — весь трафик напрямую"] = "main exit Proton VPN — all traffic direct"
        m["Ключи берутся из публичного генератора (warp-api.cfd); вводить PrivateKey не нужно."] = "Keys come from a public generator (warp-api.cfd); no PrivateKey to enter."
        m["нет ConnectivityManager"] = "no ConnectivityManager"
        m["чужих VPN нет, замеры идут по обычной сети"] = "no foreign VPN, measurements go over the normal network"
        m["чужих VPN нет"] = "no foreign VPN"
        m["неизвестный туннель"] = "unknown tunnel"
        m["замеры идут в обход"] = "measurements go around"
        m["ОБАЙТИ НЕ УДАЛОСЬ (похоже на Always-on с блокировкой других приложений)"] = "COULD NOT BYPASS (looks like Always-on with other apps blocked)"
        m["не привязаны"] = "not bound"
        m["сеть чистая: ни одного активного туннеля"] = "network is clean: not a single active tunnel"
        m["ОБАЙТИ НЕ УДАЛОСЬ"] = "COULD NOT BYPASS"
        m["экспорт AllowedIPs: весь трафик"] = "AllowedIPs export: all traffic"
        m["сервер из подбора"] = "server from the scan"
        m["весь трафик (AllowedIPs не учитываются)"] = "all traffic (AllowedIPs ignored)"
        m["весь трафик"] = "all traffic"
        m["нет такого списка"] = "no such list"
        m[" · не скачано: "] = " · not downloaded: "
        m["топ-3"] = "top 3"
        m[" · поток "] = " · thread "
        m["падение: "] = "crash: "
        m["WilyScout: прошлый запуск оборвался без ошибки в коде"] = "WilyScout: the previous run ended without a code error"
        m["устройство: "] = "device: "
        m["запуск: "] = "started: "
        m[", прожил "] = ", lived "
        m[" с, штатного закрытия не было"] = " s, no clean shutdown"
        m["Исключения в коде нет: приложение не падало, его закрыли снаружи — обычно так делает энергосбережение производителя, нехватка памяти или кнопка «остановить». Ниже — последние строки журнала на момент обрыва."] = "There is no code exception: the app did not crash, it was closed from the outside — usually done by the vendor power saving, low memory or the \"stop\" button. Below — the last journal lines at the cutoff."
        m["WilyScout: аварийное завершение"] = "WilyScout: crash"
        m["когда: "] = "when: "
        m[", запуск прожил "] = ", the run lived "
        m[" с"] = " s"
        m["— журнал, последние строки —"] = "— journal, last lines —"
        m["падений не зафиксировано"] = "no crashes recorded"
        m["падений"] = "crashes"
        m["── падения ──\n"] = "── crashes ──"
        m["Свой конфиг"] = "Own config"
        m["открыт и так — стратегия не нужна"] = "open as is — no strategy needed"
        m["открывает"] = "opens"
        m[" (быстрее, чем как есть)"] = " (faster than as is)"
        m["Контрольный сайт не открылся — итогу не верь: проверь интернет и повтори."] = "The control site did not open — do not trust the result: check the internet and retry."
        m["Всё открыто и так — на этой сети обход не нужен."] = "Everything opens as is — no bypass needed on this network."
        m["DPI: проверка не запущена — не нашлось сети мимо туннеля"] = "DPI: check not started — no network past the tunnel found"
        m["нет сети мимо туннеля"] = "no network past the tunnel"
        m[" мимо туннеля"] = " past the tunnel"
        m[", со своей стратегией"] = ", with the own strategy"
        m[", фейк — пробую"] = ", fake — trying"
        m[", фейк — не на этом Android"] = ", fake — not on this Android"
        m["DPI: итог"] = "DPI: verdict"
        m["DPI: обход в туннеле на этой сети не нужен — YouTube, X и Discord идут как раньше"] = "DPI: bypass in the tunnel not needed on this network — YouTube, X and Discord go as before"
        m["сеть"] = "network"
        m["мобильная"] = "mobile"
        m["фейк: нужен Android 9 или новее"] = "fake: Android 9 or newer required"
        m["фейк: длина подделки не та"] = "fake: wrong fake length"
        m["фейк: система не дала поменять TTL"] = "fake: the system did not allow changing TTL"
        m["фейк: sendfile ничего не отправил"] = "fake: sendfile sent nothing"
        m["фейк: остановлено"] = "fake: stopped"
        m["стратегия DPI: "] = "DPI strategy: "
        m["по проверке сети"] = "by network check"
        m["не обходить"] = "do not bypass"
        m["своя — не задана"] = "own — not set"
        m[" (эксперимент)"] = " (experimental)"
        m["Ничего не меняет — это «как есть»: такую сохранить можно, но выбрать нельзя."] = "Changes nothing — this is \"as is\": such can be saved but not chosen."
        m["настройка «своя стратегия DPI»: "] = "setting \"own DPI strategy\": "
        m["удалена"] = "removed"
        m[" — выбрана, туннель берёт её"] = " — chosen, the tunnel takes it"
        m["Подбор уже выполняется"] = "A scan is already running"
        m["подбор для мобильной сети: "] = "scan for the mobile network: "
        m["базовые замеры: собственный туннель приостановлен"] = "baseline measurements: the built-in tunnel is paused"
        m["ищу точку с выходом за рубежом (не чаще раза в сутки)"] = "looking for an endpoint with an exit abroad (at most once a day)"
        m["точек с выходом за рубежом на этой сети не нашлось — следующий поиск через сутки"] = "no endpoints with an exit abroad on this network — next search in a day"
        m["подбор остановлен — результат не сохраняю и не применяю"] = "scan stopped — not saving or applying the result"
        m["годных точек нет — конфиг, кеш и очередь остаются прежними"] = "no valid endpoints — config, cache and queue stay as before"
        m["авто-применение пропущено: туннель выключен вручную — сам его не включаю"] = "auto-apply skipped: the tunnel was turned off manually — not turning it on myself"
        m["авто-применение пропущено: нет разрешения на VPN — открой приложение и нажми «Туннель»"] = "auto-apply skipped: no VPN permission — open the app and tap \"Tunnel\""
        m["очередь не обновлена: в этом подборе нет точек, через которые идут данные"] = "queue not updated: this scan has no endpoints that pass data"
        m["мобильной сети"] = "mobile network"
        m["тройка лучших не сохранилась: "] = "top three not saved: "
        m["IPv6 серверов: указан свой список — проверяю только его, без добавления точек"] = "server IPv6: an own list is set — checking only it, without adding endpoints"
        m["IPv6 серверов: у сети есть IPv6 — проверяю IPv4 и IPv6 точки"] = "server IPv6: the network has IPv6 — checking IPv4 and IPv6 endpoints"
        m["IPv6 серверов: у выбранной сети нет глобального IPv6 или маршрута — проверяю IPv4"] = "server IPv6: the chosen network has no global IPv6 or route — checking IPv4"
        m["IPv6 серверов: сеть не определена — проверяю IPv4"] = "server IPv6: network undetermined — checking IPv4"
        m["подбор для мобильной сети: собственный туннель приостановлен"] = "scan for the mobile network: the built-in tunnel is paused"
        m["подбор для мобильной сети пропущен: SIM-карта не готова"] = "scan for the mobile network skipped: SIM not ready"
        m["подбор для мобильной сети пропущен: система не дала мобильную сеть (выключены мобильные данные?)"] = "scan for the mobile network skipped: the system did not give a mobile network (mobile data off?)"
        m["подбор для мобильной сети остановлен — результат не сохраняю"] = "scan for the mobile network stopped — not saving the result"
        m["вернуть туннель нечем: сохранённого конфига нет"] = "nothing to restore the tunnel with: no saved config"
        m["возврат"] = "restore"
        m["вернуть туннель нечем: сохранённый конфиг не разбирается"] = "nothing to restore the tunnel with: the saved config does not parse"
        m["возврат туннеля: "] = "tunnel restore: "
        m[" (все зеркала генератора недоступны — попробуйте позже или импортируйте .conf вручную)"] = " (all generator mirrors unavailable — try later or import a .conf manually)"
        m["Не удалось расшифровать сохранённые профили"] = "Could not decrypt the saved profiles"
        m["главный поток сейчас:\n"] = "main thread now:\n"
        m["второй выход: файл конфига — "] = "second exit: config file — "
        m["свой конфиг: добавление — "] = "own config: adding — "
        m["бекап: файл не прочитался — "] = "backup: the file could not be read — "
        m["бекап: «Сохранить как» — "] = "backup: \"Save as\" — "
        m["навигация"] = "navigation"
        m["разделы настроек"] = "settings sections"
        m["разделы обхода"] = "bypass sections"
        m["список приложений: свёртка"] = "app list: collapse"
        m["разделы вкладки «Туннели»"] = "\"Tunnels\" tab sections"
        m["настройки в поля"] = "settings into fields"
        m["мусорные параметры"] = "junk parameters"
        m["список ресурсов"] = "resource list"
        m["кнопки"] = "buttons"
        m["диагностика скорости"] = "speed diagnostics"
        m["переключатели автоматики: "] = "automation switches: "
        m["приложения"] = "apps"
        m["списки сайтов"] = "site lists"
        m["панель «Туннели»"] = "the \"Tunnels\" panel"
        m["вкладка «Туннелирование»: "] = "the \"Tunneling\" tab: "
        m["маршруты"] = "routes"
        m["подпись точки"] = "endpoint label"
        m["список точек"] = "endpoint list"
        m["доступность"] = "availability"
        m["причина выключения"] = "turn-off reason"
        m["упрощённый экран не настроился: "] = "the simple screen did not set up: "
        m["оформление «Премиум» не настроилось: "] = "the \"Premium\" look did not set up: "
        m["экран: интерфейс построен, версия "] = "screen: UI built, version "
        m["начальные экраны не открылись: "] = "the welcome screens did not open: "
        m["запуск интерфейса"] = "UI start"
        m["клавиша"] = "key"
        m["экран: «назад» свернул раскрытые разделы"] = "screen: \"back\" collapsed the expanded sections"
        m["экран: закрыт штатно (не обрыв)"] = "screen: closed normally (not a cutoff)"
        m["экран: ушёл с экрана (в фон или под шторку)"] = "screen: left the screen (background or the shade)"
        m["экран: на виду"] = "screen: visible"
        m["обновление экрана: "] = "screen refresh: "
        m["Свой выход"] = "Own exit"
        m["разрешение «без ограничений»: прошу"] = "permission \"unrestricted\": asking"
        m["разрешение «без ограничений»: открываю настройки"] = "permission \"unrestricted\": opening settings"
        m["Удалить профиль шума?"] = "Remove the noise profile?"
        m["Удалить"] = "Remove"
        m["список шумов изменён"] = "noise list changed"
        m["＋ Добавить свой шум (SNI)"] = "＋ Add own noise (SNI)"
        m["Вернуть стандартные"] = "Restore standard"
        m["список шумов восстановлен"] = "noise list restored"
        m["например, example.com"] = "for example, example.com"
        m["Свой QUIC-шум"] = "Own QUIC noise"
        m["Укажи домен для SNI. Приложение создаст QUIC-профиль с этим именем."] = "Enter a domain for SNI. The app will create a QUIC profile with this name."
        m["Добавить"] = "Add"
        m["добавлен свой шум"] = "own noise added"
        m["Проверь домен или профиль уже есть в списке"] = "Check the domain, or the profile is already in the list"
        m["кеш"] = "cache"
        m["касание"] = "tap"
        m["справка «Не работает?»"] = "the \"Not working?\" help"
        m["вопрос «не работает второй выход»: заново получаю ключ Proton без аккаунта"] = "the \"second exit not working\" issue: getting a no-account Proton key again"
        m["справка: не удалось построить разделы — "] = "help: could not build the sections — "
        m["разделы настроек: "] = "settings sections: "
        m["разделы обхода: "] = "bypass sections: "
        m["сворачиваемые настройки: "] = "collapsible settings: "
        m["список приложений: "] = "app list: "
        m["вкладка «Маршруты»: "] = "the \"Routes\" tab: "
        m["браузер — только к нужным сайтам: адреса собраны — с следующего подключения (сразу — «Сохранить и применить»)"] = "browser — only to needed sites: addresses built — from the next connection (immediately — \"Save and apply\")"
        m["браузер — только к нужным сайтам: адреса не собрались — браузер пока идёт целиком"] = "browser — only to needed sites: addresses not built — the browser goes entirely for now"
        m["второй выход: "] = "second exit: "
        m["сборка перед применением: "] = "build before applying: "
        m["применение: "] = "applying: "
        m["приложения по умолчанию: "] = "default apps: "
        m["приложения по спискам: "] = "apps by lists: "
        m["второй выход по умолчанию: "] = "second exit by default: "
        m["включено «только выбранные»; "] = "\"only selected\" is on; "
        m["уже второй выход"] = "already second exit"
        m["всегда WARP"] = "always WARP"
        m["исключено из туннеля"] = "excluded from the tunnel"
        m["снято с туннеля руками"] = "removed from the tunnel manually"
        m["список доступности: "] = "availability list: "
        m["итог проверки DPI: "] = "DPI check result: "
        m["DPI: проверка стратегии не удалась: "] = "DPI: strategy check failed: "
        m["сравнение маршрутов: "] = "route comparison: "
        m["сравнение: шаг не показался — "] = "comparison: the step did not appear — "
        m["сеть не определена"] = "network undetermined"
        m["WilyScout — сравнение маршрутов"] = "WilyScout — route comparison"
        m["Подробно:"] = "Details:"
        m["выгрузка сравнения маршрутов: "] = "route comparison export: "
        m["замер отменён"] = "measurement cancelled"
        m["Глобальная диагностика: не удалось выключить туннель: "] = "Global diagnostics: could not turn off the tunnel: "
        m["Глобальная диагностика завершена; собственный туннель оставлен выключенным"] = "Global diagnostics finished; the built-in tunnel left off"
        m["DPI: проверка не удалась: "] = "DPI: check failed: "
        m["доступность: проверка не удалась: "] = "availability: check failed: "
        m["первый подбор: Wi-Fi и сразу мобильная сеть"] = "first scan: Wi-Fi and the mobile network right away"
        m["кнопка «Подобрать»"] = "the \"Find\" button"
        m["── подбор "] = "── scan "
        m[" · подключить после"] = " · connect after"
        m[", подключить после"] = ", connect after"
        m["полный подбор остаётся кнопкой, фон (дозор, запасные точки, выход) обновляется сам"] = "full scan stays a button; the background (watch, spare endpoints, exit) refreshes itself"
        m["настройки автоматики"] = "automation settings"
        m["IPv6 адреса серверов: изменение вступит в силу при следующем подборе"] = "server IPv6 addresses: the change takes effect at the next scan"
        m["память сетей: "] = "network memory: "
        m["второй выход: шаги Proton — "] = "second exit: Proton steps — "
        m["второй выход: Proton кнопкой — "] = "second exit: Proton by button — "
        m["сброс: "] = "reset: "
        m["вставлен в поле"] = "pasted into the field"
        m["второй выход: выбор страны — "] = "second exit: country choice — "
        m["стратегия DPI: экран — "] = "DPI strategy: screen — "
        m["Telegram: экран — "] = "Telegram: screen — "
        m["доступность: "] = "availability: "
        m["Глобальная диагностика: "] = "Global diagnostics: "
        m["бекап: сохранение — "] = "backup: saving — "
        m["бекап: "] = "backup: "
        m["выгружено: "] = "exported: "
        m["состояние: "] = "state: "
        m["туннель работает"] = "tunnel works"
        m["туннель не поднят"] = "tunnel not up"
        m[", сервис держит туннель"] = ", the service holds the tunnel"
        m[", выключен вручную"] = ", turned off manually"
        m["✗ нет ответа"] = "✗ no answer"
        m["мимо туннеля"] = "past the tunnel"
        m[", проверено "] = ", checked "
        m["вид экрана: "] = "screen view: "
        m["упрощённый"] = "simple"
        m["расширенный"] = "advanced"
        m["адрес замера вне туннеля"] = "the measurement address is outside the tunnel"
        m["замер не удался"] = "measurement failed"
        m[", полный замер"] = ", full measurement"
        m[", короткий замер"] = ", short measurement"
        m["сеть: "] = "network: "
        m["неизвестно"] = "unknown"
        m[", приложения: "] = ", apps: "
        m["все"] = "all"
        m["── журнал туннеля ──"] = "── tunnel journal ──"
        m["── последний подбор ──"] = "── last scan ──"
        m["первичный"] = "primary"
        m["проверка на заморозку"] = "freeze check"
        m["проверка сайтов"] = "site check"
        m["быстрый старт: проверяю"] = "quick start: checking"
        m["Проверяю доступность ресурсов"] = "Checking resource availability"
        m["Проверяю топ-"] = "Checking top "
        m["мобильная сеть получена"] = "mobile network acquired"
        m["импорт"] = "import"
        m["сохранённый"] = "saved"
        m["второй выход: страна — "] = "second exit: country — "
        m["любая, ближние первыми"] = "any, nearest first"
        m["второй выход: итог — "] = "second exit: result — "
        m["второй выход"] = "second exit"
        m["второй выход: кнопка «Обновить адреса и проверить выход»"] = "second exit: the \"Refresh addresses and check the exit\" button"
        m["нет ответа"] = "no answer"
        m["второй выход: переподключаю по кнопке — новые адреса в маршруты"] = "second exit: reconnecting by button — new addresses into the routes"
        m["второй выход: проверка — "] = "second exit: check — "
        m["выход приложений: список не обновился — "] = "app exit: the list did not refresh — "
        m["список лучших конфигов: "] = "best config list: "
        m["автоматические отметки сняты"] = "automatic ticks removed"
        m["обновить списки: "] = "refresh lists: "
        m["маршруты по спискам не в деле"] = "list routes not involved"
        m["; не собралось: "] = "; failed to build: "
        m["кнопка «Включить» (нет конфига)"] = "the \"Connect\" button (no config)"
        m["ключ аккаунта был негодным — взял свежий и подключаюсь"] = "the account key was invalid — took a fresh one, connecting"
        m["подключение отложено: идёт подбор — перебор не начат"] = "connection postponed: scan in progress — no endpoint walkthrough started"
        m["подключение отменено кнопкой — следующие точки не пробую"] = "connection cancelled by button — not trying further endpoints"
        m["туннель выключен вручную во время перебора — следующие точки не пробую"] = "tunnel turned off manually during the walkthrough — not trying further endpoints"
        m["известные точки не работают — подбираю новые и подключусь к лучшей"] = "known endpoints do not work — finding new ones, will connect to the best"
        m["авто-подбор после молчания точек"] = "auto-scan after endpoints went silent"
        m["сохранение настроек: "] = "saving settings: "
        m["сервис закрыла система; ограничение батареи для приложения уже снято"] = "the system closed the service; the battery restriction for the app is already lifted"
        m["сервис закрыла система, а ограничение батареи включено — предлагаю снять"] = "the system closed the service and the battery restriction is on — offering to lift it"
        m["окно про ограничение батареи не открылось: "] = "the battery-restriction window did not open: "
        m["прошлый запуск завершился падением"] = "the previous run ended in a crash"
        m["регион выхода не определён: Cloudflare не ответил"] = "exit region undetermined: Cloudflare did not answer"
        m["endpoint неизвестен"] = "endpoint unknown"
        m["переключаюсь"] = "switching"
        m["точки очереди"] = "queue endpoints"
        m["нет связи"] = "no link"
        m["сеть пропала"] = "network lost"
        m["нет сети"] = "no network"
        m["сервер не отвечает"] = "server not answering"
        m["загрузка через туннель"] = "download through the tunnel"
        m["рукопожатие есть"] = "handshake present"
        m["только что"] = "just now"
        m["переключение вида экрана: "] = "screen view switch: "
        m["окно «остановить подбор?» не открылось: "] = "the \"stop the scan?\" dialog did not open: "
        m["подбор остановлен человеком"] = "scan stopped by the user"
        m["кнопка упрощённого экрана: "] = "simple screen button: "
        m["упрощённый экран: "] = "simple screen: "
        m["выбор резервной точки: "] = "backup endpoint choice: "
        m["выход приложения: "] = "app exit: "
        m["Proton: туннель "] = "Proton: tunnel "
        m["ещё подключается"] = "still connecting"
        m["выключен"] = "off"
        m[" — прошу сначала туннель"] = " — asking for the tunnel first"
        m["второй выход: туннель для Proton — "] = "second exit: tunnel for Proton — "
        m["второй выход: окно выбора файла не открылось — "] = "second exit: the file picker did not open — "
        m["свой конфиг: окно выбора не открылось — "] = "own config: the picker did not open — "
        m["файл не открылся"] = "the file did not open"
        m["в свои конфиги"] = "into own configs"
        m["из файла"] = "from file"
        m["второй выход: в выбранном файле нет конфига WireGuard"] = "second exit: the chosen file has no WireGuard config"
        m["бекап: в «Загрузки» не записался — предлагаю «Сохранить как»"] = "backup: did not write to \"Downloads\" — offering \"Save as\""
        m["бекап: окно «Сохранить как» не открылось — отдаю через «Поделиться»"] = "backup: the \"Save as\" window did not open — handing over via \"Share\""
        m["бекап: окно выбора файла не открылось"] = "backup: the file picker did not open"
        m["файл"] = "file"
        m["бекап: восстановление — "] = "backup: restore — "
        m[" (копия старого формата: только основные настройки)"] = " (old-format copy: main settings only)"
        m["начальные экраны: пропущены — сразу упрощённый режим"] = "welcome screens: skipped — straight to the simple mode"
        m["приветствие — «Не хочу ничего решать»"] = "welcome — \"I do not want to decide anything\""
        m["второй выход — «Пропустить»"] = "second exit — \"Skip\""
        m["первый запуск"] = "first launch"
        m["; сняты: "] = "; unticked: "
        m["Proton: сохранённый конфиг найден — включу второй выход после стабильного WARP"] = "Proton: saved config found — will enable the second exit after a stable WARP"
        m["Proton: второй выход уже настроен пользователем — автоматическую замену не делаю"] = "Proton: the second exit is already set up by the user — no automatic replacement"
        m["Proton: второй выход включён без конфига — не перезаписываю настройки автоматически"] = "Proton: the second exit is on without a config — not overwriting the settings automatically"
        m["Proton: автоматическую попытку уже делал недавно — повторю после паузы"] = "Proton: an automatic attempt was made recently — will retry after a pause"
        m["Proton: жду успешный WARP-туннель для автоматической настройки без аккаунта"] = "Proton: waiting for a successful WARP tunnel for the no-account auto setup"
        m["Proton: WARP не стал доступен за отведённое время — автонастройку отложил"] = "Proton: WARP did not become available in time — auto setup postponed"
        m["Включаю сохранённый Proton Free после успешного поиска точек"] = "Enabling the saved Proton Free after a successful endpoint search"
        m["Второй выход Proton включён"] = "The Proton second exit is on"
        m["Proton: сохранённый пользовательский конфиг оставляю без изменений"] = "Proton: keeping the saved user config unchanged"
        m["Proton: запрашиваю безаккаунтный ключ у Proton через рабочий WARP; ближняя страна — первой"] = "Proton: requesting a no-account key from Proton through the working WARP; nearest country first"
        m["Proton: автоматическое применение — "] = "Proton: auto-apply — "
        m["Proton: туннель работает — запрашиваю новый бесплатный ключ и подбираю сервер"] = "Proton: the tunnel works — requesting a new free key and picking a server"
        m["второй выход: туннель работает — открываю выбор Proton"] = "second exit: the tunnel works — opening the Proton choice"
        m["второй выход: сначала туннель, потом выбор Proton"] = "second exit: tunnel first, then the Proton choice"
        m["второй выход: туннель за 15 минут не заработал — выбор Proton не открываю"] = "second exit: the tunnel did not start within 15 minutes — not opening the Proton choice"
        m["Proton: туннель заработал — запрашиваю новый бесплатный ключ и подбираю сервер"] = "Proton: the tunnel is up — requesting a new free key and picking a server"
        m["второй выход: туннель заработал — открываю выбор Proton"] = "second exit: the tunnel is up — opening the Proton choice"
        m["выбор приложений: "] = "app choice: "
        m["встроенное «Туннелирование»: "] = "built-in \"Tunneling\": "
        m["подсети загрузятся по «Обновить списки»"] = "subnets will load via \"Refresh lists\""
        m["список пуст"] = "list empty"
        m["туннелирование: панель открыта — "] = "tunneling: panel opened — "
        m["все приложения"] = "all apps"
        m["предпросмотр маршрутов: "] = "route preview: "
        m["очередь предпросмотра: "] = "preview queue: "
        m["шторка «Туннелирование»: не раскрылась целиком — "] = "the \"Tunneling\" sheet did not expand fully — "
        m["туннелирование: приложения — "] = "tunneling: apps — "
        m["туннелирование: списки — "] = "tunneling: lists — "
        m["никакие (галочки сняты)"] = "none (all unticked)"
        m["; напрямую — "] = "; direct — "
        m["ничего"] = "nothing"
        m["туннелирование (упрощённый экран): "] = "tunneling (simple screen): "
        m[" · выход по выбору: "] = " · exit by choice: "
        m["маршруты: вкладка не обновилась — "] = "routes: the tab did not refresh — "
        m["туннелирование"] = "tunneling"
        m["сброс по умолчанию: начинаю — всё как после установки"] = "reset to defaults: starting — everything as after installation"
        m["фоновый подбор"] = "background scan"
        m["настройки"] = "settings"
        m["обновления"] = "updates"
        m["точки"] = "endpoints"
        m["конфиг туннеля"] = "tunnel config"
        m["файлы конфигов"] = "config files"
        m["итог подбора"] = "scan result"
        m["сервис"] = "service"
        m["сброс по умолчанию: готово"] = "reset to defaults: done"
        m[", бекап не записан"] = ", backup not written"
        m[" — не получилось: "] = " — failed: "
        m["сброс: экран не пересоздался — "] = "reset: the screen did not recreate — "
        m["обновления: "] = "updates: "
        m["%.1f МБ"] = "%.1f MB"
        m["тема оформления: "] = "theme: "
        m["дизайн оформления: "] = "design: "
        m["смена дизайна: экран не пересоздался — "] = "design change: the screen did not recreate — "
        m["цвет оформления: "] = "color: "
        m["экран «Маршрут»"] = "the \"Route\" screen"
        m["второй выход: включён пользователем с экрана маршрутов"] = "second exit: enabled by the user from the routes screen"
        m["второй выход: отключён пользователем с экрана маршрутов"] = "second exit: disabled by the user from the routes screen"
        m["Второй выход включён — настройки применены"] = "Second exit enabled — settings applied"
        m["Второй выход отключён — настройки применены"] = "Second exit disabled — settings applied"
        m["экран маршрута: "] = "route screen: "
        m["мобильная сеть"] = "mobile network"
        m["Не удалось зашифровать профили в Android Keystore"] = "Could not encrypt profiles in Android Keystore"
        m["＋ Создать конфиг"] = "＋ Create config"
        m["Мои конфиги"] = "My configs"
        m["Закрыть"] = "Close"
        m["Создание профилей пока поддерживает только WARP, не сторонний сервер"] = "Profile creation currently supports only WARP, not a third-party server"
        m["Ключ для нового конфига"] = "Key for the new config"
        m["Отдельный ключ предпочтителен для другого устройства. Текущий ключ может конфликтовать при одновременном использовании. Новый ключ выдаёт сторонний генератор, который видит его приватную часть."] = "A separate key is preferable for another device. The current key can conflict when used simultaneously. The new key is issued by a third-party generator that sees its private part."
        m["Новый ключ"] = "New key"
        m["Ключ приложения"] = "App key"
        m["Отмена"] = "Cancel"
        m["Клиент"] = "Client"
        m["Назад"] = "Back"
        m["сейчас весь трафик"] = "currently all traffic"
        m["AllowedIPs для этого конфига"] = "AllowedIPs for this config"
        m["экспорт AllowedIPs:"] = "AllowedIPs export:"
        m["каналы:"] = "channels:"
        m["Мобильная"] = "Mobile"
        m[" · только handshake"] = " · handshake only"
        m["Свой Endpoint (шум текущего конфига)"] = "Own endpoint (current config noise)"
        m["Точки для экспорта (несколько — ZIP)"] = "Endpoints for export (several — ZIP)"
        m["Далее"] = "Next"
    }

    private fun fillExact2(m: MutableMap<String, String>) {
        m["Свой Endpoint"] = "Own endpoint"
        m["Свой"] = "Own"
        m["Выберите хотя бы одну точку"] = "Choose at least one endpoint"
        m["Например, мама (необязательно)"] = "For example, mom (optional)"
        m["Название для списка"] = "A name for the list"
        m["Создать"] = "Create"
        m["Получаем отдельный аккаунт WARP…"] = "Getting a separate WARP account…"
        m["Генератор вернул текущий ключ; новый профиль не создан"] = "The generator returned the current key; no new profile created"
        m["Некорректный ключ аккаунта"] = "Invalid account key"
        m["Этот ключ уже есть в «Моих конфигах». Используйте существующий профиль."] = "This key is already in \"My configs\". Use the existing profile."
        m["Закончились номера профилей"] = "Out of profile numbers"
        m["Не удалось сохранить счётчик"] = "Could not save the counter"
        m["Отдельный аккаунт"] = "Separate account"
        m["Сохранить в Загрузки"] = "Save to Downloads"
        m["Поделиться файлом"] = "Share the file"
        m["Маршруты AllowedIPs"] = "AllowedIPs routes"
        m["Обновить точки из подборов"] = "Refresh endpoints from scans"
        m["Проверить точки на текущей сети"] = "Check endpoints on the current network"
        m["Удалить профиль из приложения? Уже отправленные файлы останутся действительными."] = "Remove the profile from the app? Files already sent stay valid."
        m["Повреждён профиль"] = "Profile corrupted"
        m["Маршруты обновлены. Ранее выгруженные файлы не изменены."] = "Routes updated. Previously exported files unchanged."
        m["Проверка общего ключа отключена: она может нарушить активное подключение."] = "Shared-key check off: it can disturb the active connection."
        m["Проверка создаёт рукопожатие с этим ключом и может мешать устройству, где профиль сейчас включён. Продолжить?"] = "The check makes a handshake with this key and can disturb the device where the profile is currently on. Continue?"
        m["Проверить"] = "Check"
        m["Проверяем handshake через активную сеть (возможно, через VPN)…"] = "Checking the handshake through the active network (possibly through a VPN)…"
        m["handshake подтверждён"] = "handshake confirmed"
        m["Проверка: данные не проверялись"] = "Check: data was not verified"
        m["Не удалось создать файл"] = "Could not create the file"
        m["Не удалось открыть файл"] = "Could not open the file"
        m["Не удалось завершить запись"] = "Could not finish writing"
        m["Нет каталога загрузок приложения"] = "No app downloads directory"
        m["Предполагаемые адреса из белых списков"] = "Presumed addresses from whitelists"
        m["Яндекс"] = "Yandex"
        m["ВКонтакте"] = "VKontakte"
        m["Обычные контрольные сайты"] = "Regular control sites"
        m["DNS-проверка (A-записи; системный DNS сравнивается с Cloudflare и Google DoH):"] = "DNS check (A records; the system DNS is compared with Cloudflare and Google DoH):"
        m["DoH-контроль не ответил — сравнение невозможно"] = "the DoH control did not answer — comparison impossible"
        m["системный DNS не вернул адрес, хотя хотя бы один DoH ответил"] = "the system DNS returned no address although at least one DoH answered"
        m["ответ системного DNS отличается; это повод проверить, но не доказательство подмены (CDN может выдавать разные IP)"] = "the system DNS answer differs; a reason to check, but not proof of spoofing (a CDN can return different IPs)"
        m["системный ответ совпал хотя бы с одним DoH"] = "the system answer matched at least one DoH"
        m["Важно: разные IP у CDN/балансировщиков могут быть нормой. Отчёт показывает расхождения, а не выносит автоматический диагноз."] = "Note: different IPs from a CDN/balancer can be normal. The report shows discrepancies, not an automatic diagnosis."
        m["отправка тела"] = "body send"
        m["ответ сервера"] = "server answer"
        m["Передача принята этим контрольным узлом. Это не тест всех подсетей и не точный диагноз лимита пакетов."] = "The transfer was accepted by this control node. This is not a test of all subnets nor a precise diagnosis of a packet limit."
        m["Узел ответил отказом/ошибкой; по одному HTTP-ответу нельзя определить причину или сделать вывод о фильтрации."] = "The node answered with a refusal/error; a single HTTP answer cannot determine the cause or prove filtering."
        m["Cloudflare: загрузка контрольного файла 4 МиБ"] = "Cloudflare: downloading the 4 MiB control file"
        m["Cloudflare: отправка контрольных 256 КиБ"] = "Cloudflare: uploading the 256 KiB control data"
        m["Для всех этапов используется один и тот же узел Cloudflare, IPv4, HTTPS и объём данных. Замер процесса WilyScout — ориентир маршрута, не трафик UID других приложений и не скорость видео."] = "All stages use the same Cloudflare node, IPv4, HTTPS and data volume. Measuring the WilyScout process — a route reference, not the traffic of other apps' UIDs nor video speed."
        m["скорость не засчитана"] = "speed not counted"
        m["DNS: системный ответ и два DoH-контроля"] = "DNS: system answer and two DoH controls"
        m["Сайты и признаки белых списков"] = "Sites and whitelist signs"
        m["Отправка контрольных 64 КБ"] = "Sending the 64 KB control data"
        m["Сравнение HTTPS-контролей (проверки идут напрямую, без VPN):"] = "HTTPS control comparison (checks run directly, without VPN):"
        m["Контрольные HTTPS-сайты проверены; проверяю дополнительные признаки белых списков"] = "Control HTTPS sites checked; checking additional whitelist signs"
        m["контрольные сигналы похожи на режим белых списков"] = "control signals look like a whitelist mode"
        m["характерный рисунок белых списков не выявлен"] = "no characteristic whitelist pattern found"
        m["контрольные узлы не ответили; возможно, нет обычного доступа или недоступны сами узлы"] = "control nodes did not answer; possibly no plain access or the nodes themselves are down"
        m["результаты неоднозначны"] = "results ambiguous"
        m["Это эвристика, не доказательство фильтрации. Молчание UDP-пробы не доказывает блокировку; итог сверяйте с реальным WG-подбором."] = "This is a heuristic, not proof of filtering. A silent UDP probe does not prove a block; cross-check the result with a real WG scan."
        m["Proton: автоматическая настройка без аккаунта после успешного UDP-подбора; страна любая, ближние первые"] = "Proton: automatic no-account setup after a successful UDP scan; any country, nearest first"
        m["Proton: «Подключить второй выход» — выбор способа"] = "Proton: \"Connect second exit\" — choosing the way"
        m["Proton: автонастройку отменили на экране второго выхода"] = "Proton: auto setup cancelled on the second-exit screen"
        m["Proton: вход в аккаунт"] = "Proton: account sign-in"
        m["Proton: неверный логин или пароль"] = "Proton: wrong login or password"
        m["Proton: второй фактор — только ключ безопасности (FIDO2), такой вход не поддерживается"] = "Proton: second factor — security key only (FIDO2), such sign-in is not supported"
        m["Proton: второй фактор — жду код"] = "Proton: second factor — waiting for the code"
        m["Proton: код второго фактора не ввели"] = "Proton: the second-factor code was not entered"
        m["Proton: без аккаунта, напрямую у Proton"] = "Proton: no account, directly from Proton"
        m["Proton: без аккаунта, сторонний сервис proton-generation"] = "Proton: no account, third-party proton-generation service"
        m["Proton (сервис): ключ зарегистрирован"] = "Proton (service): key registered"
        m[", срок не сообщён"] = ", term not reported"
        m["Proton: ключ получен, сервер не выбран — второй выход не менял"] = "Proton: key received, server not chosen — the second exit unchanged"
        m["Proton: проверку «я не робот» отменили"] = "Proton: the \"I am not a robot\" check was cancelled"
        m["Proton: отменено"] = "Proton: cancelled"
        m["посредник Proton — только https"] = "Proton middleman — https only"
        m["посредник Proton: пустая цепочка сертификатов"] = "Proton middleman: empty certificate chain"
        m["клиентские сертификаты не нужны"] = "client certificates not needed"
        m["Отключить второй выход"] = "Turn off the second exit"
        m["Включить второй выход"] = "Turn on the second exit"
        m["Этап: "] = "Stage: "
        m["Версия: "] = "Version: "
        m["Устройство: "] = "Device: "
        m["адреса не нашлись ("] = "addresses not found ("
        m["адресов второго выхода нет"] = "no second-exit addresses"
        m["Telegram: поиск прокси не запущен — не нашлось сети мимо туннеля"] = "Telegram: proxy search not started — no network past the tunnel found"
        m["Telegram: ни один прокси не довёл до Telegram"] = "Telegram: no proxy reached Telegram"
        m["имя не находится"] = "name not resolving"
        m["фоновый подбор пропущен: туннель выключен вручную — в фоне ничего не делаю"] = "background scan skipped: the tunnel is off manually — doing nothing in the background"
        m["фоновый подбор отложен: туннель работает, жду зарядку и выключенный экран"] = "background scan postponed: the tunnel is running, waiting for charging and screen off"
        m["фоновый подбор: телефон на зарядке, экран выключен — туннель на время подбора приостанавливаю"] = "background scan: phone charging, screen off — pausing the tunnel for the scan"
        m["Туннеля в этой сборке нет"] = "No tunnel in this build"
        m["в этой сборке туннеля нет: собирай flavor tunnel"] = "no tunnel in this build: build the tunnel flavor"
        m["──── новая попытка ────"] = "──── new attempt ────"
        m["журнал пуст"] = "journal empty"
        m["туннель ещё не запускался"] = "the tunnel has not started yet"
        m["нет журнала"] = "no journal"
        m["WilyScout: журнал туннеля"] = "WilyScout: tunnel journal"
        m["ноль пакетов за"] = "zero packets for"
        m["туннель есть, интернета нет"] = "tunnel up, no internet"
        m["handshake не прошёл"] = "handshake failed"
        m["endpoint молчит"] = "endpoint silent"
        m["VpnService не выдал tun"] = "VpnService did not issue a tun"
        m["конфиг не разбирается"] = "config does not parse"
        m["нет конфигурации"] = "no configuration"
        m["сокет"] = "socket"
        m["startForeground отказал"] = "startForeground refused"
        m["нулевой трафик"] = "zero traffic"
        m["ноль пакетов"] = "zero packets"
        m["обновления: системную загрузку убрали (в шторке или в «Загрузках») — не качаю"] = "updates: the system download was removed (in the shade or in \"Downloads\") — not downloading"
        m["обновления: системная загрузка скачала испорченный файл (контрольная сумма не сошлась) — удалил, качаю сам"] = "updates: the system download fetched a corrupted file (checksum mismatch) — deleted, downloading myself"
        m["ни байта"] = "not a byte"
        m["обновления: системная загрузка идёт дольше 30 минут — больше не слежу; скачает — Android покажет «Загрузка завершена»"] = "updates: the system download takes over 30 minutes — no longer watching; when it finishes Android will show \"Download complete\""
        m["встала"] = "removed"
        m["через туннель"] = "through the tunnel"
        m["напрямую"] = "directly"
        m["контрольная сумма сошлась"] = "checksum matched"
        m["контрольная сумма не сошлась"] = "checksum mismatch"
        m["сверить было не с чем"] = "nothing to compare against"
        m["бета: GitHub API сейчас не отвечает (без входа — 60 запросов в час на адрес), попробуй позже"] = "beta: GitHub API is not answering right now (60 requests per hour per address without sign-in), try later"
        m["бета: на странице релизов пока нет бета-версий"] = "beta: no beta versions on the releases page yet"
        m["бета: в ленте релизов нет бета-версий"] = "beta: no beta versions in the releases feed"
        m["ответ GitHub не разобрался"] = "the GitHub answer did not parse"
        m["в ответе нет тега"] = "no tag in the answer"
        m["GitHub не назвал последний релиз"] = "GitHub did not name the latest release"
        m["стоит в очереди"] = "queued"
        m["идёт"] = "running"
        m["соединяется"] = "connecting"
        m["повторяет попытку после ошибки сети"] = "retrying after a network error"
        m["ждёт сеть"] = "waiting for network"
        m["ждёт Wi-Fi"] = "waiting for Wi-Fi"
        m["приостановлена"] = "paused"
        m["не скачала: "] = "did not download: "
        m["не продолжить с места обрыва"] = "cannot resume from the break"
        m["нет памяти для «Загрузок»"] = "no storage for \"Downloads\""
        m["файл уже есть"] = "file already exists"
        m["ошибка записи файла"] = "file write error"
        m["обрыв связи"] = "connection break"
        m["мало места"] = "low on space"
        m["слишком много переадресаций"] = "too many redirects"
        m["неожиданный ответ сервера"] = "unexpected server answer"
        m["скачала файл"] = "downloaded the file"
        m["причина неизвестна"] = "reason unknown"
        m["файл испорчен (контрольная сумма не сошлась)"] = "file corrupted (checksum mismatch)"
        m["адрес GitHub не нашёлся"] = "the GitHub address did not resolve"
        m["GitHub не отвечает"] = "GitHub is not answering"
        m["соединение с GitHub не установилось"] = "connection to GitHub was not established"
        m["защищённое соединение с GitHub оборвалось"] = "the secure connection to GitHub broke"
        m["«Загрузки» не приняли файл"] = "\"Downloads\" did not accept the file"
        m["файл в «Загрузках» не открылся"] = "the file in \"Downloads\" did not open"
        m["сервер продолжил не с того места"] = "the server resumed from the wrong place"
        m["файл пустой"] = "file is empty"
        m["начальные экраны: приложения — «Пропустить», остаётся набор по умолчанию"] = "initial screens: apps — \"Skip\", the default set stays"
        m["второй выход — «Настроить»"] = "second exit — \"Set up\""
        m["второй выход — свой файл .conf"] = "second exit — own .conf file"
        m["закрыты кнопкой «Назад»"] = "closed with the \"Back\" button"
        m["начальные экраны: "] = "initial screens: "
        m["туннель остановлен: приложение обновилось"] = "tunnel stopped: the app was updated"
        m["туннель остановлен: телефон перезагружался"] = "tunnel stopped: the phone rebooted"
        m["туннель не запущен"] = "tunnel not started"
        m["нет разрешения на VPN"] = "no VPN permission"
        m["открой приложение и нажми «Включить туннель» ещё раз — система спросит разрешение один раз"] = "open the app and tap \"Enable tunnel\" again — the system will ask permission once"
        m["сервис остановился без причины"] = "the service stopped without a reason"
        m["сервис не написал ни строки — похоже, не запустился"] = "the service did not write a single line — seems it did not start"
        m["обычно это endpoint, который не отвечает на инициацию: смени профиль шума или порт"] = "usually this is an endpoint that does not answer the initiation: change the noise profile or the port"
        m["туннель остановлен"] = "tunnel stopped"
        m["туннель закрыт"] = "tunnel closed"
        m["туннель закрыт ("] = "tunnel closed ("
        m["сервис остановлен"] = "service stopped"
        m["данные не идут"] = "no data flows"
        m["(без шума)"] = "(no noise)"
        m["сеть режет чистый WireGuard — следующую попытку делаю с маской (шум TLS/QUIC)"] = "the network cuts plain WireGuard — the next attempt goes with a disguise (TLS/QUIC noise)"
        m["сеть пропускает рукопожатие, но режет данные — беру следующую точку; помогает и другой профиль шума"] = "the network passes the handshake but cuts data — taking the next point; another noise profile helps too"
        m["порт закрыт"] = "port closed"
        m["порт не обслуживает WARP в этой сети — следующая точка поднимется сама"] = "the port does not serve WARP in this network — the next point will come up by itself"
        m["молчит"] = "silent"
        m["ответа нет"] = "no answer"
        m["endpoint молчит: помогает другой профиль шума или другой порт"] = "endpoint silent: another noise profile or another port helps"
        m["ключ"] = "key"
        m["ключи не подошли: нажми «Сканировать и подобрать» — они будут получены заново"] = "keys did not fit: tap \"Scan and pick\" — they will be obtained anew"
        m["нажми «Включить туннель» ещё раз — перебор точек начнётся с другой пары адрес:порт"] = "tap \"Enable tunnel\" again — the point iteration will start from a different address:port pair"
        m["собственный туннель WilyScout"] = "WilyScout own tunnel"
        m["телефон загрузился"] = "phone booted"
        m["приложение обновилось"] = "app updated"
        m["открой приложение и нажми «Включить» — система спросит разрешение"] = "open the app and tap \"Enable\" — the system will ask for permission"
        m["другая"] = "another"
        m["%.2f ГБ"] = "%.2f GB"
        m[" с; "] = " s; "
        m["туннель выключен вручную — сам больше не включаю, пока не нажмёшь «Включить»"] = "tunnel off manually — not turning it on myself anymore until you tap \"Enable\""
        m["старт пропущен: туннель выключили вручную уже после начала подключения"] = "start skipped: the tunnel was turned off manually after the connection began"
        m["туннель уже поднимается или работает"] = "the tunnel is already raising or running"
        m["система перезапустила сервис, но туннель выключен вручную — сам не включаю"] = "the system restarted the service, but the tunnel is off manually — not turning it on myself"
        m["туннель не включён"] = "tunnel not on"
        m["нет конфигурации — запуск пропущен"] = "no configuration — start skipped"
        m["прошлая попытка закончилась, но не освободила туннель — освобождаю"] = "the previous attempt ended but did not release the tunnel — releasing"
        m["система отозвала VPN"] = "the system revoked the VPN"
        m["включён другой VPN или снято разрешение — нажми «Подключить», когда он станет не нужен"] = "another VPN is on or the permission was revoked — tap \"Connect\" when it is not needed"
        m["система отозвала VPN: разрешение осталось за нами — слот перехвачен извне"] = "the system revoked the VPN: we still hold the permission — the slot was taken over from outside"
        m["нажми «Подключить» — туннель вернётся; повторяется — проверь автоподключение и «Постоянную VPN» у других VPN-приложений"] = "tap \"Connect\" — the tunnel will come back; if it repeats — check auto-connect and \"Always-on VPN\" on the other VPN apps"
        m["система отозвала VPN: разрешение VPN у приложения снято в настройках системы"] = "the system revoked the VPN: the app's VPN permission was removed in system settings"
        m["при следующем подключении Android спросит разрешение снова"] = "Android will ask for the permission again on the next connect"
        m["других VPN-приложений не видно — возможно, VPN выключен кнопкой в настройках системы"] = "no other VPN apps visible — the VPN was probably turned off with the button in system settings"
        m["туннель переподнимется сам; если повторяется — пришли журнал"] = "the tunnel will re-raise itself; if it repeats — send the journal"
        m["подъём отменён: этот экземпляр сервиса уже закрыт системой"] = "raise cancelled: this service instance is already closed by the system"
        m["конфиг не разбирается: нет PrivateKey или PublicKey"] = "config does not parse: no PrivateKey or PublicKey"
        m["нет разрешения на VPN (после переустановки его дают заново) — нажми «Подключить»"] = "no VPN permission (it is granted anew after reinstall) — tap \"Connect\""
        m["protect() отказал — туннель не поднят во избежание петли"] = "protect() refused — the tunnel was not raised to avoid a loop"
        m["UDP-сокет создан и защищён"] = "UDP socket created and protected"
        m["второй выход включён"] = "second exit on"
        m["второй выход выключен"] = "second exit off"
        m["Telegram — через второй выход: так выбрано в «Маршрутах» (автоматика не применяется)"] = "Telegram — through the second exit: chosen so in \"Routes\" (no automation applied)"
        m["Telegram — всегда через WARP: так выбрано в «Маршрутах», второй выход для него выключен, вопросов не задаю"] = "Telegram — always through WARP: chosen so in \"Routes\", the second exit is off for it, no questions asked"
        m["Telegram: выбран «Второй выход», но второго выхода в этой сессии нет — Telegram идёт через WARP"] = "Telegram: \"Second exit\" chosen, but there is no second exit this session — Telegram goes through WARP"
        m["VpnService не выдал tun (обычно уже работает другой VPN)"] = "VpnService did not issue a tun (usually another VPN is already running)"
        m["основной"] = "main"
        m["второй"] = "second"
        m["Proton недоступен"] = "Proton unavailable"
        m["основной Proton не поднялся — трафик не переключаю на WARP"] = "main Proton did not come up — not switching traffic to WARP"
        m["выход по приложениям: второго выхода в этой сессии нет — приложения с «Второй выход» идут через WARP"] = "per-app exit: no second exit this session — apps with \"Second exit\" go through WARP"
        m["подъём уступил следующей попытке: сокет уже закрыт"] = "the raise yielded to the next attempt: the socket is already closed"
        m["рукопожатие жду до 5,4 с, а не 2,6"] = "waiting for the handshake up to 5.4 s instead of 2.6"
        m["сокет не отправляет"] = "the socket does not send"
        m["rekey не"] = "rekey not"
        m["попытка"] = "attempt"
        m["handshake не прошёл —"] = "handshake failed —"
        m["не прошёл"] = "failed"
        m["endpoint молчит или ключи не подошли"] = "endpoint silent or keys did not fit"
        m["туннель закрылся во время работы"] = "the tunnel closed while running"
        m["туннель закрыт (пира не стало)"] = "tunnel closed (the peer is gone)"
        m["сессия закрылась сама"] = "the session closed itself"
        m["туннель поднят"] = "tunnel up"
        m["невозможен"] = "impossible"
        m["беру следующий сервер"] = "taking the next server"
        m["проверь второй конфиг и его endpoint; если сервер перестал отвечать сразу после "] = "check the second config and its endpoint; if the server stopped answering right after "
        m["обновления до 1.10.26 — перезапусти на нём WireGuard/AmneziaWG"] = "the update to 1.10.26 — restart WireGuard/AmneziaWG on it"
        m["второй выход не запущен: основной туннель не поднялся"] = "second exit not started: the main tunnel did not come up"
        m["таймаут: за 25 с handshake не завершился"] = "timeout: handshake did not finish in 25 s"
        m["после подъёма"] = "after the raise"
        m["рукопожатие есть — проверяю, идут ли данные"] = "handshake present — checking whether data flows"
        m["данные идут: приложения получают ответы"] = "data flows: apps get answers"
        m["без шума"] = "no noise"
        m["ни ответа через туннель, ни одного пакета вниз"] = "no answer through the tunnel, not a single packet down"
        m["остановку данных шуму и точке не приписываю — пробую дальше"] = "not attributing the data stop to the noise or the point — trying on"
        m["остановку данных шуму не приписываю"] = "not attributing the data stop to the noise"
        m[" (проверка подбора — точку не запоминаю)"] = " (scan check — not remembering the point)"
        m["сеть сменилась — сбросил прежние соединения приложений"] = "network changed — reset the apps' previous connections"
        m["после переподключения сбросил зависшие соединения"] = "reset stuck connections after reconnecting"
        m["туннель поднят, но ноль пакетов за 8 с"] = "tunnel up but zero packets in 8 s"
        m["проверь AllowedIPs: в split-tunnel через WARP идут только перечисленные сети"] = "check AllowedIPs: in split-tunnel only the listed networks go via WARP"
        m["трафик идёт мимо туннеля (ответ пришёл мимо WARP, Telegram не отвечает)"] = "traffic goes past the tunnel (the answer arrived past WARP, Telegram is not answering)"
        m["трафик снова мимо туннеля — переподнимал меньше 15 минут назад, жду"] = "traffic past the tunnel again — re-raised less than 15 minutes ago, waiting"
        m[" — Telegram идёт через второй выход"] = " — Telegram goes through the second exit"
        m["открыт экран"] = "screen on"
        m["проверка в подборе: связи через точку нет — точку не меняю, это итог проверки"] = "check within scan: no connectivity through the point — not changing the point, this is the check result"
        m["переподключение по проверке связи выключено в настройках — туннель не трогаю"] = "reconnect-on-check is off in settings — not touching the tunnel"
        m["замер скорости после подъёма пропускаю — он занял бы весь канал"] = "skipping the post-raise speed measurement — it would take the whole channel"
        m["замер скорости после подъёма пропускаю: на этой точке и сети он прошёл "] = "skipping the post-raise speed measurement: on this point and network it ran "
        m["адрес проверки не в маршрутах туннеля"] = "the check address is not in the tunnel routes"
        m["ответ не похож на Cloudflare"] = "the answer does not look like Cloudflare"
        m["автовыбор выхода: нужен Android 10 или новее — выключен"] = "exit auto-select: needs Android 10 or newer — off"
        m["выход по приложениям: нужен Android 10 или новее — ручные правила недоступны"] = "per-app exit: needs Android 10 or newer — manual rules unavailable"
        m["выходы приложений: Android не предоставил владельца соединения; адресный второй выход выключен безопасно"] = "app exits: Android did not provide the connection owner; address-based second exit safely off"
        m["автовыбор выхода выключен — приложения снова идут как «Само»; идущие соединения доживают прежним путём"] = "exit auto-select off — apps go as \"Auto\" again; running connections live out their old path"
        m["автовыбор выхода: второй выход не поднят — приложения снова идут через WARP; замерю, когда поднимется"] = "exit auto-select: the second exit is not up — apps go via WARP again; will measure when it comes up"
        m["автопроверка медиа Telegram"] = "Telegram media auto-check"
        m["второй выход сейчас не поднят (или выключен) — автовыбору не из чего выбирать"] = "the second exit is currently not up (or off) — auto-select has nothing to choose from"
        m["выход по приложениям работает с Android 10 — автовыбор выключен"] = "per-app exit works from Android 10 — auto-select off"
        m["выход по приложениям в этой сессии не включился — включится со следующего подключения"] = "per-app exit did not turn on this session — will turn on from the next connection"
        m["Android не называет владельцев соединений — автовыбор не работает"] = "Android does not name connection owners — auto-select does not work"
        m["второй выход упал во время замера"] = "the second exit fell during the measurement"
        m["автовыбор выхода: "] = "exit auto-select: "
        m["Telegram: второй выход отключён — возвращаю на штатный маршрут"] = "Telegram: second exit disabled — returning to the regular route"
        m[" (выбран второй выход, но он сейчас не поднят — через WARP)"] = " (second exit chosen, but it is not up now — via WARP)"
        m[" (через WARP — так выбрано)"] = " (via WARP — chosen so)"
        m[" (Telegram переключён на второй выход, но он сейчас не поднят)"] = " (Telegram switched to the second exit, but it is not up now)"
        m["проверка Telegram: "] = "Telegram check: "
        m["Россию"] = "Russia"
        m["второго выхода «Нидерланды» (или «Любая — ближние первыми») обычно в 2–3 раза быстрее"] = "of the second exit \"Netherlands\" (or \"Any — nearest first\") is usually 2–3 times faster"
        m["повторное сравнение Telegram"] = "repeated Telegram comparison"
        m["сайты второго выхода идут через WARP"] = "second-exit sites go via WARP"
        m[")} — тоже через WARP"] = " — via WARP too"
        m[")} ждёт второй выход (через WARP не пускаю)"] = " waits for the second exit (not letting it via WARP)"
        m["Telegram: ответ запомнен, но выход Telegram выбран в «Маршрутах» — по нему и идёт"] = "Telegram: the answer is remembered, but the Telegram exit is chosen in \"Routes\" — it goes by it"
        m["Telegram: ответ «Оставить» — идёт через выход WARP, сутки на этой сети не спрашиваю"] = "Telegram: answer \"Keep\" — goes via the WARP exit, not asking for a day on this network"
        m["Telegram: ответ «Переключить» запомнен на сутки для этой сети — переключу, когда туннель будет на ней"] = "Telegram: answer \"Switch\" remembered for a day for this network — will switch when the tunnel is on it"
        m["Telegram: ответ «Переключить» запомнен — второго выхода в этой сессии нет, переключу при следующем подключении"] = "Telegram: answer \"Switch\" remembered — no second exit this session, will switch on the next connection"
        m["Telegram закреплён за WARP в «Маршрутах» — автоматический переход включается выбором «Само»"] = "Telegram is pinned to WARP in \"Routes\" — automatic switching is enabled by choosing \"Auto\""
        m["Telegram закреплён за вторым выходом в «Маршрутах» — автоматический возврат включается выбором «Само»"] = "Telegram is pinned to the second exit in \"Routes\" — automatic return is enabled by choosing \"Auto\""
        m["роутерный VPN с телефона не виден напрямую"] = "a router VPN is not directly visible from the phone"
        m["Telegram TCP — вне маршрутов WilyScout"] = "Telegram TCP — outside WilyScout routes"
        m["Telegram TCP ✗ не отвечает"] = "Telegram TCP ✗ not answering"
        m["DNS telegram.org через Wi-Fi-роутер: IPv4 не получен"] = "telegram.org DNS via the Wi-Fi router: no IPv4 received"
        m["роутерный Cloudflare trace: не ответил или ответ не распознан"] = "router Cloudflare trace: did not answer or answer unrecognized"
        m["Wi-Fi-роутер (в обход VPN WilyScout)"] = "Wi-Fi router (bypassing the WilyScout VPN)"
        m["ночная диагностика Telegram: физическая Wi-Fi-сеть недоступна для отдельной пробы"] = "night Telegram diagnostics: the physical Wi-Fi network is unavailable for a separate probe"
        m["WARP (ночная диагностика; маршрут не меняю)"] = "WARP (night diagnostics; not changing the route)"
        m["ночная диагностика Telegram: второй выход не поднят — сравнение пропущено"] = "night Telegram diagnostics: the second exit is not up — comparison skipped"
        m["интернет — мимо туннеля"] = "internet — past the tunnel"
        m["интернет ✗ нет ответа"] = "internet ✗ no answer"
        m["Telegram — мимо туннеля"] = "Telegram — past the tunnel"
        m["Telegram ✗ сервер не отвечает"] = "Telegram ✗ server not answering"
        m["туннель поднят, но данные через него не ходят — переподключаю"] = "tunnel up but no data flows through it — reconnecting"
        m["смена точки при «заморозке» выключена в настройках — туннель не трогаю"] = "point switching on \"freeze\" is off in settings — not touching the tunnel"
        m["адрес замера не в маршрутах туннеля"] = "the measurement address is not in the tunnel routes"
        m["полный"] = "full"
        m["короткий"] = "short"
        m["похоже на «заморозку»: данные идут первые килобайты и встают"] = "looks like a \"freeze\": data flows for the first kilobytes then stalls"
        m["загрузка через туннель встала"] = "download through the tunnel stalled"
        m["проверка связи: через туннель нет ответа"] = "connectivity check: no answer through the tunnel"
        m["адреса второго выхода обновлены — применятся при следующем подключении"] = "second-exit addresses updated — will apply on the next connection"
        m[" (новые адреса вне маршрутов туннеля заработают после переподключения)"] = " (new addresses outside the tunnel routes will work after reconnecting)"
        m["обход DPI: выключен в настройках — YouTube, X и Discord идут как раньше"] = "DPI bypass: off in settings — YouTube, X and Discord go as before"
        m["выбрано «не обходить» или своя стратегия не задана"] = "\"do not bypass\" chosen or no own strategy set"
        m["проверки не было или обходить нечего"] = "there was no check or nothing to bypass"
        m[") — всё как раньше"] = ") — everything as before"
        m["обход DPI: нужен Android 10 или новее — выключен"] = "DPI bypass: needs Android 10 or newer — off"
        m[")}. Их QUIC закрываю — перейдут на TCP; другие сайты этих приложений и "] = "). Closing their QUIC — they will switch to TCP; other sites of these apps and "
        m["всё, что напрямую не откроется, — через туннель, как раньше"] = "everything that does not open directly — via the tunnel, as before"
        m[". IPv6 у сети нет — соединения по IPv6 не разбираю, они идут через туннель"] = ". The network has no IPv6 — not parsing IPv6 connections, they go through the tunnel"
        m["обход DPI: выключен — новые соединения YouTube, X и Discord идут через туннель"] = "DPI bypass: off — new YouTube, X and Discord connections go through the tunnel"
        m["переподключаюсь, чтобы включить"] = "reconnecting to enable it"
        m["включаю обход DPI"] = "enabling DPI bypass"
        m["по нажатию"] = "on tap"
        m["Второй выход не поднят в этой сессии; замер не выполнен."] = "The second exit is not up this session; measurement not performed."
        m["Туннель WilyScout не поднят; замер не выполнен."] = "The WilyScout tunnel is not up; measurement not performed."
        m["Замер не запущен: сейчас выполняется другая проверка туннеля. Повтори этап после её окончания."] = "Measurement not started: another tunnel check is running now. Repeat the step after it finishes."
        m["выбранный туннель изменился перед началом теста"] = "the selected tunnel changed before the test start"
        m["туннель изменился во время теста; результат не сравнивается"] = "the tunnel changed during the test; the result is not compared"
        m["✓ отвечает"] = "✓ answers"
        m["✗ порт закрыт — текущий туннель не трогаю"] = "✗ port closed — not touching the current tunnel"
        m["✗ молчит — текущий туннель не трогаю"] = "✗ silent — not touching the current tunnel"
        m["система перезапустила сервис"] = "the system restarted the service"
        m["постоянный VPN (настройки Android)"] = "always-on VPN (Android settings)"
        m["автоподъём"] = "auto-raise"
        m["второй выход: ключи конфига не читаются"] = "second exit: config keys unreadable"
        m["трафик идёт через WARP"] = "traffic goes via WARP"
        m["трафик идёт через WARP; проверь Endpoint во втором конфиге"] = "traffic goes via WARP; check the Endpoint in the second config"
        m["второй выход: у сервера нет IPv4-адреса — подключаюсь напрямую, не через WARP"] = "second exit: the server has no IPv4 address — connecting directly, not via WARP"
        m["через WARP"] = "via WARP"
        m[", адрес отправителя — из второго конфига"] = ", sender address — from the second config"
        m[", адреса IPv4 во втором конфиге нет"] = ", no IPv4 address in the second config"
        m[", IPv6 у сервера нет — сайты пойдут по IPv4"] = ", the server has no IPv6 — sites will go over IPv4"
        m["protect() отказал"] = "protect() refused"
        m["второй выход: protect() отказал"] = "second exit: protect() refused"
        m["второй туннель не поднят, трафик идёт через WARP"] = "second tunnel not up, traffic goes via WARP"
        m["второй выход: connect() не удался"] = "second exit: connect() failed"
        m["проверь endpoint второго конфига"] = "check the second config's endpoint"
        m["приложения: основной Proton — весь трафик телефона включён в прямой выход"] = "apps: main Proton — all phone traffic is in the direct exit"
        m["приложения: режим «только выбранные», но список пуст — идут все"] = "apps: \"selected only\" mode but the list is empty — all go"
        m["приложения: все через туннель (исключений нет)"] = "apps: all through the tunnel (no exceptions)"
        m["приложения: все через туннель"] = "apps: all through the tunnel"
        m["сеть пропала — жду новую"] = "network gone — waiting for a new one"
        m["45 секунд без сети — снимаю туннель, чтобы трафик не уходил в пустоту"] = "45 seconds without network — dropping the tunnel so traffic does not go into the void"
        m["нет сети — туннель снят"] = "no network — tunnel dropped"
        m["не удалось следить за сетью: нет разрешения?"] = "could not watch the network: no permission?"
        m["экран включён — второй выход пробую сразу, не дожидаясь паузы"] = "screen on — trying the second exit at once, not waiting for a pause"
        m["экран включён, а туннель лежит — пробую сразу, не дожидаясь паузы"] = "screen on and the tunnel is down — trying at once, not waiting for a pause"
        m["экран включён"] = "screen on"
        m["новая сеть"] = "new network"
        m["сеть появилась"] = "network appeared"
        m["сеть не пропускает WARP: подключусь при смене сети или включении экрана, "] = "the network does not pass WARP: will connect on a network change or screen on, "
        m["или нажми «Подключить» и смени профиль шума"] = "or tap \"Connect\" and change the noise profile"
        m["не удалось подключиться — нажми «Подключить»"] = "could not connect — tap \"Connect\""
        m["сеть ещё не признана рабочей — пробую как есть"] = "the network is not yet deemed working — trying as is"
        m["повтор после неудачи"] = "retry after failure"
        m["не удалось поднять туннель: точка не работает"] = "could not raise the tunnel: the point does not work"
        m[" — все молчали, похоже на сеть, а не на точки"] = " — all were silent, looks like the network, not the points"
        m["автоповторы кончились: подключусь при смене сети или включении экрана, или нажми «Подключить»"] = "auto-retries exhausted: will connect on a network change or screen on, or tap \"Connect\""
        m["сети нет — подниму туннель сам, как только она появится"] = "no network — will raise the tunnel myself as soon as it appears"
        m["нет сети — подключусь, когда появится"] = "no network — will connect when it appears"
        m["новая сеть или включённый экран — сразу"] = "a new network or the screen on — at once"
        m["точки очереди не работают — подбираю новые"] = "queue points do not work — picking new ones"
        m["подбор не нашёл точек, через которые идут данные"] = "the scan found no points that pass data"
        m["подбор сервиса: шум по порядку — "] = "service scan: noise in order — "
        m["пробую ещё "] = "trying more "
        m[", выход: "] = ", exit: "
        m["подбор сервиса: конфиг для найденных точек не собрался"] = "service scan: config for the found points did not assemble"
        m["подбор сервиса нашёл рабочую точку: "] = "service scan found a working point: "
        m["подбор сервиса нашёл новую очередь: "] = "service scan found a new queue: "
        m[" — поднимаю туннель сразу, прежние точки остаются запасными"] = " — raising the tunnel at once, previous points stay as backup"
        m["(туннель вернётся сам, а включишь экран — сразу)"] = "(the tunnel will return by itself, and if you turn the screen on — at once)"
        m["подбираю точки для этой Wi-Fi — туннель вернётся сам"] = "picking points for this Wi-Fi — the tunnel will return by itself"
        m["тихий подбор прерван: экран включён — возвращаю туннель"] = "quiet scan interrupted: screen on — returning the tunnel"
        m["экран включён во время подбора"] = "screen on during the scan"
        m["тихий подбор: новых точек не нашлось — возвращаю прежнюю"] = "quiet scan: no new points found — returning the previous one"
        m["тихий подбор окончен"] = "quiet scan finished"
        m["ищу точку с выходом за рубежом — туннель вернётся сам"] = "looking for a point with a foreign exit — the tunnel will return by itself"
        m["поиск выхода за рубежом прерван: экран включён — возвращаю туннель, следующий поиск через сутки"] = "foreign-exit search interrupted: screen on — returning the tunnel, next search in a day"
        m["экран включён во время поиска"] = "screen on during the search"
        m["поиск выхода за рубежом не удался — возвращаю прежнюю точку, следующий поиск через сутки"] = "foreign-exit search failed — returning the previous point, next search in a day"
        m["поиск выхода за рубежом: точек с выходом за рубежом на этой сети не нашлось — "] = "foreign-exit search: no points with a foreign exit found on this network — "
        m["возвращаю прежнюю, следующий поиск через сутки"] = "returning the previous one, next search in a day"
        m["поиск выхода окончен"] = "exit search finished"
        m["медленный повтор"] = "slow retry"
        m["ответа не было"] = "there was no answer"
        m["сессия не пересогласовывается"] = "the session does not renegotiate"
        m["перестал отвечать"] = "stopped answering"
        m["перебор с учётом дозора: "] = "iteration accounting for the watchdog: "
        m["дозор: пробы не уходят (ошибки сокета) — выключен до переподключения"] = "watchdog: probes do not go out (socket errors) — off until reconnect"
        m[" — молчат именно эти точки"] = " — it is these points that are silent"
        m["новые соединения к WARP сейчас не проходят, точки мёртвыми не считаю"] = "new connections to WARP do not pass right now, not counting points as dead"
        m["дозор: "] = "watchdog: "
        m["сеть вернулась — поднимаю туннель без нажатия"] = "network returned — raising the tunnel without a tap"
        m["сеть вернулась сама"] = "network returned by itself"
        m["ответ пришёл мимо WARP"] = "the answer arrived past WARP"
        m["ключ пустой"] = "the key is empty"
    }

    private fun fillExact3(m: MutableMap<String, String>) {
        m["ключ не читается — скопируйте его целиком, от «vpn://» до конца"] = "the key is unreadable — copy it whole, from \"vpn://\" to the end"
        m["ключ не распаковался — скорее всего, он скопирован не целиком"] = "the key did not unpack — most likely it was not copied whole"
        m["внутри ключа нет описания сервера"] = "there is no server description inside the key"
        m["это ключ сервиса Amnezia (Premium или Free): конфига в нём нет — сервис выдаёт его только своему приложению. Подойдёт ключ своего сервера Amnezia с протоколом AmneziaWG или WireGuard"] = "this is an Amnezia service key (Premium or Free): it holds no config — the service issues it only to its own app. A key for your own Amnezia server with the AmneziaWG or WireGuard protocol will fit"
        m["в ключе нет ни одного подключения"] = "the key contains no connections"
        m["в ключе не хватает ключей или адреса сервера"] = "the key lacks keys or the server address"
        m["конфиг из ключа не разобрался"] = "the config from the key could not be parsed"
        m["это ключ полного доступа к серверу (для управления им): своего подключения в нём нет. В AmneziaVPN откройте сервер → «Поделиться» и выдайте доступ по AmneziaWG — получится ключ подключения"] = "this is a full-access server key (for managing it): it has no connection of your own. In AmneziaVPN open the server → \"Share\" and issue access via AmneziaWG — that produces a connection key"
        m["OpenVPN через Cloak"] = "OpenVPN via Cloak"
        m["Полный AWG: Jc/Jmin/Jmax/H*/S*/I1..I2. Нужен, если провайдер режет голый WireGuard."] = "Full AWG: Jc/Jmin/Jmax/H*/S*/I1..I2. Needed if the provider cuts bare WireGuard."
        m["Обычный WireGuard"] = "Plain WireGuard"
        m["Только PrivateKey/Address/DNS/MTU + Peer. Мусорные пакеты вырезаются: их стоковый клиент не понимает (и не умеет), поэтому часть endpoint'ов с ним ляжет."] = "Only PrivateKey/Address/DNS/MTU + Peer. Junk packets are cut out: the stock client does not understand them (and cannot), so some endpoints will fail with it."
        m["Для Clash/Mihomo: прокси + amnezia-wg-option блоком, маршруты берутся из allowed-ips."] = "For Clash/Mihomo: proxy + amnezia-wg-option block, routes are taken from allowed-ips."
        m["Только каналы (routes)"] = "Routes only"
        m["Не конфиг, а то, что вставить в AllowedIPs/роуты клиента: WG сам по себе не умеет «туннелировать по домену», поэтому домены уже развёрнуты в /32 и /128."] = "Not a config, but what to paste into the client AllowedIPs/routes: WG by itself cannot \"tunnel by domain\", so the domains are already expanded into /32 and /128."
        m["маршрутов нет: список доменов пуст или ничего не разрешилось"] = "no routes: the domain list is empty or nothing resolved"
        m["# Домены здесь уже развёрнуты в IP: WireGuard не умеет правила по именам, только маршруты."] = "# Domains here are already expanded to IPs: WireGuard cannot do name rules, only routes."
        m["# Собранные адреса устаревают (CDN меняет IP) — обнови списки, если что-то из этого перестало открываться."] = "# Gathered addresses go stale (CDN changes IPs) — refresh the lists if any of this stops opening."
        m["# AWG-мусор (Jc/Jmin/H*/S*/I*) вырезан: стоковый WireGuard их не понимает.\n"] = "# AWG junk (Jc/Jmin/H*/S*/I*) is cut: stock WireGuard does not understand it.\n"
        m["# Если с этим конфигом endpoint молчит — нужен клиент с AmneziaWG (AWG).\n"] = "# If the endpoint is silent with this config — you need a client with AmneziaWG (AWG).\n"
        m["чётная длина hex обязательна"] = "even hex length required"
        m["ChaCha20-Poly1305 nonce = 12 байт"] = "ChaCha20-Poly1305 nonce = 12 bytes"
        m["ChaCha20: ключ 32 байта, nonce 12 байт"] = "ChaCha20: key 32 bytes, nonce 12 bytes"
        m["HChaCha20: ключ 32, nonce 16 байт"] = "HChaCha20: key 32, nonce 16 bytes"
        m["XChaCha20-Poly1305: ключ 32, nonce 24 байта"] = "XChaCha20-Poly1305: key 32, nonce 24 bytes"
        m["нечего сравнивать: список ресурсов пуст"] = "nothing to compare: the resource list is empty"
        m["В приложении ByeDPI включи «режим прокси» (SOCKS5), а не режим VPN — два VPN одновременно Android не даёт."] = "In the ByeDPI app enable \"proxy mode\" (SOCKS5), not VPN mode — Android does not allow two VPNs at once."
        m["адрес прокси не задан"] = "proxy address not set"
        m["прокси недоступен"] = "proxy unreachable"
        m["Видео YouTube"] = "YouTube video"
        m["Картинки YouTube"] = "YouTube images"
        m["Сервер видео YouTube"] = "YouTube video server"
        m["Редиректор видео YouTube"] = "YouTube video redirector"
        m["Сайты за Cloudflare"] = "Sites behind Cloudflare"
        m["Google (контроль)"] = "Google (control)"
        m["открыт напрямую"] = "open directly"
        m["проверка не успела"] = "the check ran out of time"
        m["Проверка не дала результатов."] = "The check produced no results."
        m["Контрольный сайт не открылся — сеть не работает или не удалось выйти мимо туннеля. Итогу не верь: проверь интернет (или выключи туннель) и повтори."] = "The control site did not open — the network is down or getting past the tunnel failed. Do not trust the result: check the internet (or turn the tunnel off) and retry."
        m["Обход DPI поможет: "] = "DPI bypass will help: "
        m["Обход DPI на этой сети ничего не открывает."] = "DPI bypass opens nothing on this network."
        m["По адресу (нужен VPN): "] = "By address (VPN needed): "
        m["Не помогают эти приёмы: "] = "These tricks do not help: "
        m["Открыто и так: "] = "Open as is: "
        m["Перестановку и фейк проверить не удалось: система не дала поменять TTL."] = "Reorder and fake could not be checked: the system did not allow changing TTL."
        m["Фейк на этом телефоне не отправился (нужен Android 9 или новее, и система должна это позволять) — приёмы с фейком пропущены."] = "The fake would not send on this phone (Android 9 or newer needed, and the system must allow it) — tricks with fake skipped."
        m["меняется"] = "changes"
        m["не меняется"] = "does not change"
        m["DPI: итог — "] = "DPI: verdict — "
        m["%.1f Мбит/с"] = "%.1f Mbit/s"
        m["Редиректор"] = "Redirector"
        m["редиректор ответил без имени кластера"] = "the redirector answered without a cluster name"
        m["редиректор не ответил"] = "the redirector did not answer"
        m["DNS сети не отдал адрес"] = "the network DNS gave no address"
        m["нет групп"] = "no groups"
        m["нет доступа к TTL"] = "no TTL access"
        m["фейк на этом телефоне не отправить"] = "the fake cannot be sent on this phone"
        m["сервер не ответил на запрос"] = "the server did not answer the request"
        m["не поддерживается"] = "not supported"
        m["остановлено"] = "stopped"
        m["рукопожатие TLS встало"] = "TLS handshake stalled"
        m["тишина"] = "silence"
        m["отказ в подключении"] = "connection refused"
        m["нет маршрута до сервера"] = "no route to the server"
        m["сброс после приветствия TLS"] = "reset after the TLS greeting"
        m["сброс соединения"] = "connection reset"
        m["сервер закрыл соединение сразу после приветствия"] = "server closed the connection right after the greeting"
        m["соединение закрыто"] = "connection closed"
        m["сертификат не прошёл проверку — подмена?"] = "certificate failed verification — spoofing?"
        m["ошибка TLS: "] = "TLS error: "
        m["рукопожатие не сходится"] = "handshake mismatch"
        m["TLS закрыт при отправке"] = "TLS closed while sending"
        m["сервер закрыл соединение"] = "server closed the connection"
        m["сервер закрыл TLS"] = "server closed TLS"
        m["запрос не уходит"] = "the request does not leave"
        m["TLS закрыт до запроса"] = "TLS closed before the request"
        m["обход DPI: система не называет, чьи соединения, — разбирать нечего, всё идёт через туннель"] = "DPI bypass: the system does not name whose connections — nothing to dispatch, everything goes through the tunnel"
        m["сервер ответил ошибкой TLS"] = "the server answered with a TLS error"
        m["до сервера дошёл фейк — TTL велик"] = "the fake reached the server — TTL too big"
        m["нет ответа на подключение — похоже на блокировку по адресу"] = "no answer to the connection — looks like an address block"
        m["обход DPI: дальше неудачи не пишу по одной — итог будет при отключении"] = "DPI bypass: not logging further failures one by one — the summary comes at shutdown"
        m["как есть"] = "as is"
        m["разрез"] = "split"
        m["перестановка"] = "reorder"
        m["перестановка с OOB"] = "reorder with OOB"
        m["фейк"] = "fake"
        m["строка пустая — пример: --split 1+s --disorder 3+s"] = "the line is empty — example: --split 1+s --disorder 3+s"
        m["в строке нет ни одного приёма — первое сообщение уйдёт как есть"] = "no trick in the line — the first message goes as is"
        m["--fake-tls-mod: фейк у нас всегда — настоящее приветствие с другим именем и случайными полями (как rand,orig)"] = "--fake-tls-mod: the fake is always present here — a real greeting with another name and random fields (like rand,orig)"
        m["--auto=redirect бывает только у HTTP — у нас любая неудача (тишина, сброс, ошибка TLS) включает следующую группу"] = "--auto=redirect exists only for HTTP — here any failure (silence, reset, TLS error) engages the next group"
        m["--md5sig: в Android эта опция ядра обычно выключена — пропускаю (фейк держится на TTL)"] = "--md5sig: this kernel option is usually off in Android — skipping (the fake relies on TTL)"
        m["--drop-sack: без root телефон так не умеет — пропускаю"] = "--drop-sack: a phone cannot do this without root — skipping"
        m["--fake-data: свои данные фейка не поддерживаются — фейк строится из настоящего приветствия"] = "--fake-data: custom fake data is not supported — the fake is built from the real greeting"
        m["--fake-offset: не поддерживается — фейк начинается с начала приветствия"] = "--fake-offset: not supported — the fake starts at the greeting beginning"
        m["--mod-http: только для HTTP, а обход у нас — для HTTPS (TLS) — пропускаю"] = "--mod-http: for HTTP only, while our bypass is for HTTPS (TLS) — skipping"
        m["--udp-fake: QUIC этих приложений и так закрывается (они переходят на TCP) — UDP-фейки не нужны"] = "--udp-fake: QUIC of these apps is closed anyway (they move to TCP) — UDP fakes are not needed"
        m["--hosts/--proto/--ipset/--pf/--round не нужны: обход и так только для выбранных сервисов — пропускаю"] = "--hosts/--proto/--ipset/--pf/--round not needed: the bypass only covers selected services anyway — skipping"
        m["адрес, порт и прочие настройки самого прокси ByeDPI телефону не нужны — пропускаю"] = "the ByeDPI proxy address, port and other settings are not needed on the phone — skipping"
        m["это не запись handshake TLS"] = "this is not a TLS handshake record"
        m["две записи TLS"] = "two TLS records"
        m["перестановка + две записи"] = "reorder + two records"
        m["лишний байт (OOB)"] = "extra byte (OOB)"
        m["разрез + перестановка"] = "cut + reorder"
        m["мелкая нарезка"] = "fine slicing"
        m["две записи + OOB"] = "two records + OOB"
        m["фейк (TTL 3)"] = "fake (TTL 3)"
        m["фейк (TTL 5)"] = "fake (TTL 5)"
        m["фейк (TTL 8)"] = "fake (TTL 8)"
        m["своя стратегия"] = "own strategy"
        m["система не дала поменять TTL"] = "the system did not let me change TTL"
        m["внезапный конец"] = "unexpected end"
        m["незакрытая строка"] = "unterminated string"
        m["оборван escape"] = "truncated escape"
        m["короткий \\u"] = "short \\u"
        m["плохой \\u"] = "bad \\u"
        m["незакрытый объект"] = "unterminated object"
        m["ожидался ',' или '}'"] = "expected ',' or '}'"
        m["незакрытый массив"] = "unterminated array"
        m["ожидался ',' или ']'"] = "expected ',' or ']'"
        m["ClientHello не помещается в пакет «как Chrome»"] = "ClientHello does not fit into the \"like Chrome\" packet"
        m["без мусорных пакетов — чистый WireGuard"] = "without junk packets — clean WireGuard"
        m["фиксированный TLS-like шаблон (1 вариант генератора)"] = "fixed TLS-like pattern (generator variant 1)"
        m["SIP INVITE / 100 Trying (3 вариант генератора)"] = "SIP INVITE / 100 Trying (generator variant 3)"
        m["HTTP-подобный шум"] = "HTTP-like noise"
        m["весь трафик (0.0.0.0/0, ::/0)"] = "all traffic (0.0.0.0/0, ::/0)"
        m["маршрутов нет: списки не загружены или ничего не разрешилось"] = "no routes: lists not downloaded or nothing resolved"
        m["без подсетей Telegram не работает: клиенты ходят по IP, минуя DNS"] = "without Telegram subnets Telegram does not work: clients go by IP, bypassing DNS"
        m["Ресурсы, заблокированные для РФ-адресов"] = "Resources blocked for RU addresses"
        m["лежат с российского IP, через WARP оживают"] = "down from a Russian IP, come alive through WARP"
        m["СМИ"] = "Media"
        m["Аниме"] = "Anime"
        m["Прочее заблокированное"] = "Other blocked"
        m["Google (вход и аккаунт)"] = "Google (sign-in and account)"
        m["вход в аккаунт и токены Google для YouTube, Gemini, Play, Meet"] = "Google account sign-in and tokens for YouTube, Gemini, Play, Meet"
        m["Все заблокированные — Russia all"] = "All blocked — Russia all"
        m["Сайты, банящие дата-центры"] = "Sites that ban data centers"
        m["Cloudflare/CDN отвечают 403 с арендованных IP — через WARP лягут, держим напрямую"] = "Cloudflare/CDN answer 403 from rented IPs — WARP would break them, kept direct"
        m["Российские сервисы с инфраструктурой за рубежом"] = "Russian services with infrastructure abroad"
        m["банки/маркетплейсы: при чужом выходе часто не работают или просят подтверждение"] = "banks/marketplaces: behind a foreign exit they often break or ask for confirmation"
        m["Zscaler (только подсети)"] = "Zscaler (subnets only)"
        m["домена нет — корпоративный туннель ловится только по IP"] = "no domain — a corporate tunnel is caught only by IP"
        m["Все подсети списков (v4)"] = "All list subnets (v4)"
        m["Все подсети списков (v6)"] = "All list subnets (v6)"
        m["в кеше нет"] = "not in cache"
        m["есть в кеше (дата неизвестна)"] = "in cache (date unknown)"
        m["обновлён только что"] = "updated just now"
        m["из конфига"] = "from config"
        m["пустой хост"] = "empty host"
        m["в ответе нет страны"] = "no country in the answer"
        m["ответ не HTTP"] = "answer is not HTTP"
        m["SOCKS5: прокси требует аутентификацию — в ByeDPI её включить нечего, проверь адрес порта"] = "SOCKS5: the proxy requires authentication — there is nothing to enable it with in ByeDPI, check the port address"
        m["SOCKS5: кривый заголовок ответа"] = "SOCKS5: malformed answer header"
        m["отказ сервера"] = "server refusal"
        m["запрещено правилами"] = "forbidden by rules"
        m["сеть недоступна"] = "network unreachable"
        m["хост недоступен"] = "host unreachable"
        m["команда не поддерживается"] = "command not supported"
        m["тип адреса не поддерживается"] = "address type not supported"
        m["Москва"] = "Moscow"
        m["Санкт-Петербург"] = "Saint Petersburg"
        m["Красноярск"] = "Krasnoyarsk"
        m["Екатеринбург"] = "Yekaterinburg"
        m["Новосибирск"] = "Novosibirsk"
        m["Казань"] = "Kazan"
        m["Ростов-на-Дону"] = "Rostov-on-Don"
        m["Краснодар"] = "Krasnodar"
        m["Сочи"] = "Sochi"
        m["Уфа"] = "Ufa"
        m["Владивосток"] = "Vladivostok"
        m["Хабаровск"] = "Khabarovsk"
        m["Иркутск"] = "Irkutsk"
        m["Калининград"] = "Kaliningrad"
        m["Нижний Новгород"] = "Nizhny Novgorod"
        m["Самара"] = "Samara"
        m["Челябинск"] = "Chelyabinsk"
        m["Пермь"] = "Perm"
        m["Хельсинки"] = "Helsinki"
        m["Стокгольм"] = "Stockholm"
        m["Таллин"] = "Tallinn"
        m["Рига"] = "Riga"
        m["Вильнюс"] = "Vilnius"
        m["Варшава"] = "Warsaw"
        m["Франкфурт"] = "Frankfurt"
        m["Амстердам"] = "Amsterdam"
        m["Копенгаген"] = "Copenhagen"
        m["Осло"] = "Oslo"
        m["Прага"] = "Prague"
        m["Вена"] = "Vienna"
        m["Будапешт"] = "Budapest"
        m["Бухарест"] = "Bucharest"
        m["София"] = "Sofia"
        m["Кишинёв"] = "Chisinau"
        m["Минск"] = "Minsk"
        m["Киев"] = "Kyiv"
        m["Стамбул"] = "Istanbul"
        m["Тбилиси"] = "Tbilisi"
        m["Ереван"] = "Yerevan"
        m["Баку"] = "Baku"
        m["Алматы"] = "Almaty"
        m["Астана"] = "Astana"
        m["Ташкент"] = "Tashkent"
        m["Бишкек"] = "Bishkek"
        m["Лондон"] = "London"
        m["Париж"] = "Paris"
        m["Мадрид"] = "Madrid"
        m["Милан"] = "Milan"
        m["Цюрих"] = "Zurich"
        m["Дюссельдорф"] = "Düsseldorf"
        m["Гамбург"] = "Hamburg"
        m["Мюнхен"] = "Munich"
        m["Берлин"] = "Berlin"
        m["Брюссель"] = "Brussels"
        m["Дублин"] = "Dublin"
        m["Лиссабон"] = "Lisbon"
        m["Афины"] = "Athens"
        m["Белград"] = "Belgrade"
        m["Загреб"] = "Zagreb"
        m["Любляна"] = "Ljubljana"
        m["Братислава"] = "Bratislava"
        m["Дубай"] = "Dubai"
        m["Сингапур"] = "Singapore"
        m["Токио"] = "Tokyo"
        m["Гонконг"] = "Hong Kong"
        m["открылся"] = "opened"
        m["сайт ответил без страны — проверить не удалось"] = "the site answered without a country — could not verify"
        m["нет ответа (истекло время ожидания)"] = "no answer (timed out)"
        m["имя не нашлось (DNS)"] = "name not found (DNS)"
        m["соединение отклонено"] = "connection refused"
        m["защищённое соединение оборвано — похоже на блокировку"] = "secure connection cut — looks like a block"
        m["соединение оборвалось"] = "connection dropped"
        m["ответил не тот сервер (заглушка?)"] = "the wrong server answered (a stub?)"
        m["туннель для проверки не поднялся"] = "the tunnel for the check did not come up"
        m["не задан адрес проверки"] = "no check address set"
        m["сервер отказал (403)"] = "the server refused (403)"
        m["нет ключа — рукопожатие не построить"] = "no key — cannot build the handshake"
        m[" данных нет"] = " no data"
        m["таймаут TCP"] = "TCP timeout"
        m["без VPN"] = "no VPN"
        m["2-й выход"] = "2nd exit"
        m["сторонний VPN"] = "third-party VPN"
        m["Замеров нет."] = "No measurements."
        m["Место · маршрут · ↓ загрузка · ↑ отдача · пинг · пробы"] = "Place · route · ↓ download · ↑ upload · ping · probes"
        m["нет проб"] = "no probes"
        m["тело ответа не пришло"] = "the response body did not arrive"
        m["пустой ответ"] = "empty answer"
        m["встаёт посреди загрузки"] = "stalls mid-download"
        m["не грузится"] = "does not load"
        m["не проверено"] = "not checked"
        m["перенаправление без адреса"] = "redirect without an address"
        m["перенаправление не разобрано"] = "redirect not parsed"
        m["слишком много перенаправлений"] = "too many redirects"
        m[" — ответ слишком короткий, скорость не посчитать"] = " — the answer is too short to compute speed"
        m["медиа встаёт: данные остановились посреди загрузки"] = "media stalls: data stopped mid-download"
        m["медиа ✗ загрузка не пошла"] = "media ✗ the download did not start"
        m["медиа не проверено: загрузка ушла не на сервер Telegram"] = "media not checked: the download went not to the Telegram server"
        m["медиа не проверено"] = "media not checked"
        m["по умолчанию у генератора"] = "generator default"
        m["реклама + трекеры"] = "ads + trackers"
        m["Безмежа.У"] = "Bezmezha.U"
        m["ChatGPT/Gemini, российский DoH-фолбэк"] = "ChatGPT/Gemini, Russian DoH fallback"
        m["ChatGPT/Gemini · адрес по имени"] = "ChatGPT/Gemini · address by name"
        m["WARP: контроль (в РФ работает без VPN)"] = "WARP: control (works in RF without VPN)"
        m["главная страница"] = "main page"
        m["подключение к серверам Telegram"] = "connection to Telegram servers"
        m["серверы приложения"] = "app servers"
        m["какую страну видит сайт"] = "which country the site sees"
        m["сервер Discord"] = "Discord server"
        m["служебная страница"] = "service page"
        m["свой сайт"] = "own site"
        m["Кто я для Cloudflare"] = "Who I am for Cloudflare"
        m["IP-гео через туннель"] = "IP geo through the tunnel"
        m["# WARP Scout — отчёт"] = "# WARP Scout — report"
        m["## Заметки"] = "## Notes"
        m["## Кандидаты"] = "## Candidates"
        m["| # | endpoint | шум | вердикт | RTT min | потеря | балл |"] = "| # | endpoint | noise | verdict | RTT min | loss | score |"
        m["## Доступность ресурсов"] = "## Resource availability"
        m["| ресурс | итог | код/ошибка | время |"] = "| resource | result | code/error | time |"
        m["<p class=dim>Нет кандидатов.</p>"] = "<p class=dim>No candidates.</p>"
        m["Приватного ключа нет/он не Curve25519 — точный handshake недоступен, переключаемся на эвристики UDP/TLS."] = "No private key / it is not Curve25519 — exact handshake unavailable, switching to UDP/TLS heuristics."
        m["белые списки: предварительная проверка выключена — подбор как в 1.10.50"] = "whitelists: pre-check off — scan as in 1.10.50"
        m["Режим MASQUE принудительно запрошен; TCP-транспорт туннеля не подтверждён"] = "MASQUE mode forced; the tunnel TCP transport is unconfirmed"
        m["whitelist: MASQUE принудительно запрошен пользователем"] = "whitelist: MASQUE forced by the user"
        m["Контрольные пробы похожи на whitelist, но этого недостаточно для диагноза; сверяю с реальным WG/UDP-сканом"] = "Control probes look like a whitelist, but that is not enough for a diagnosis; cross-checking with a real WG/UDP scan"
        m["whitelist: есть предварительные признаки, не подтверждённый диагноз; обычный UDP-подбор не отключаю"] = "whitelist: preliminary signs present, unconfirmed diagnosis; keeping the usual UDP scan on"
        m["Предварительная детекция неоднозначная; дальше проверяю реальные WireGuard handshakes на UDP-пуле"] = "Preliminary detection is ambiguous; next I check real WireGuard handshakes on the UDP pool"
        m["whitelist: предварительный тест UNCLEAR — сверяю вывод с реальными WG/UDP-handshake на пуле"] = "whitelist: preliminary test UNCLEAR — cross-checking against real WG/UDP handshakes on the pool"
        m["Контрольные пробы не ответили; проверяю валидный WireGuard handshake на сохранённых и обычных UDP-точках"] = "Control probes did not answer; checking a valid WireGuard handshake on saved and regular UDP endpoints"
        m["whitelist: контрольные пробы молчат — запускаю проверку реальных WG/UDP endpoints"] = "whitelist: control probes silent — starting a check of real WG/UDP endpoints"
        m["whitelist: обычный режим, UDP-скан как обычно"] = "whitelist: normal mode, UDP scan as usual"
        m["Быстрый старт: сохранённые точки проверены заново, полный скан не понадобился."] = "Quick start: saved endpoints re-verified, a full scan was not needed."
        m["ищу выход за рубежом полным подбором"] = "looking for an exit abroad with a full scan"
        m["сохранённая конфигурация не подтвердилась — полный подбор"] = "the saved configuration did not confirm — full scan"
        m["быстрый старт: проверяю сохранённые точки — "] = "quick start: checking saved endpoints — "
        m[" · шум "] = " · noise "
        m["Пул endpoint'ов переключён на MASQUE подсети (TCP 443)"] = "Endpoint pool switched to MASQUE subnets (TCP 443)"
        m["пул: MASQUE подсети для белых списков"] = "pool: MASQUE subnets for whitelists"
        m["первичный TLS-скан (MASQUE TCP 443)"] = "primary TLS scan (MASQUE TCP 443)"
        m["первичный UDP-скан"] = "primary UDP scan"
        m["TLS-проверка MASQUE подтверждает только доступность TCP; реальный WG-handshake через TCP не подтверждён"] = "The MASQUE TLS check confirms only TCP reachability; a real WG handshake over TCP is unconfirmed"
        m["MASQUE: TLS отвечает, но без ответа WireGuard через TCP точку не считаю рабочей"] = "MASQUE: TLS answers, but without a WireGuard answer over TCP I do not count the endpoint as working"
        m["фаза 2: пропускаем — только TLS (MASQUE)"] = "phase 2: skipping — TLS only (MASQUE)"
        m["Чистый WireGuard (none) в первичном скане не ответил — фазу 2 проверяю с масками: "] = "Clean WireGuard (none) did not answer in the primary scan — checking phase 2 with masks: "
        m[" · данные ✓"] = " · data ✓"
        m[" · данных нет"] = " · no data"
        m[" — рукопожатие проходит, а данные нет: сеть режет сам туннель"] = " — the handshake passes, but data does not: the network cuts the tunnel itself"
        m["Выход WARP по точкам: "] = "WARP exit by endpoints: "
        m[" — все в России: там медиа Telegram и часть сайтов режут фильтры"] = " — all in Russia: Telegram media and some sites are cut by filters there"
        m["Проверяю доступность ресурсов без туннеля (это база сравнения)…"] = "Checking resource availability without the tunnel (the comparison baseline)…"
        m["MASQUE TLS-кандидаты не проверены как WireGuard-туннель: TCP-транспорт не подключён к сервису"] = "MASQUE TLS candidates were not verified as a WireGuard tunnel: TCP transport not connected to the service"
        m["MASQUE: TLS-кандидаты только диагностические — не сохраняю их как рабочие WG-точки"] = "MASQUE: TLS candidates are diagnostic only — not saving them as working WG endpoints"
        m["Сборка без встроенного туннеля: проверка «изнутри» пропущена, отранжировано по сетевым пробам."] = "Build without a built-in tunnel: the \"from inside\" check skipped, ranked by network probes."
        m["Данные встали у всех проверенных вариантов — не доверяю долгой проверке, оставляю итог обычной"] = "Data stalled on all checked variants — not trusting the long check, keeping the regular result"
        m["Ключа нет — точки проверены только по TLS, рукопожатие не проверялось."] = "No key — endpoints checked by TLS only, handshake not verified."
        m["эвристический режим: без ключа — только TLS, UDP-рукопожатий не будет"] = "heuristic mode: no key — TLS only, no UDP handshakes"
        m["сгенерировано WARP Scout"] = "generated by WARP Scout"
        m["Готово: ни один кандидат не набрал баллов."] = "Done: no candidate scored any points."
        m["Готово: рукопожатие у части точек есть, но данные не пошли ни через одну — прежние конфиг и очередь не трогаю."] = "Done: some endpoints handshook, but data flowed through none — keeping the previous config and queue untouched."
        m["Готово: ни одна точка не ответила — прежние конфиг и очередь не трогаю."] = "Done: no endpoint answered — keeping the previous config and queue untouched."
        m["Точек с выходом за рубежом на этой сети не нашлось — выход через "] = "No endpoints with an exit abroad on this network — exit via "
        m["ошибка"] = "error"
        m["нет адресов"] = "no addresses"
        m["пустой HTTP-ответ"] = "empty HTTP answer"
        m["не распознан статус HTTP"] = "HTTP status not recognized"
        m["ответ получен"] = "answer received"
        m["таймаут"] = "timeout"
        m["Проверка отменена во время HTTPS baseline; остальные сетевые пробы не запускались"] = "Check cancelled during the HTTPS baseline; the other network probes did not run"
        m["фактический WG/UDP-скан: endpoints не проверялись"] = "actual WG/UDP scan: endpoints were not checked"
        m["в момент скана UDP до части пула доходил — это не подтверждает общий default-deny"] = "at scan time UDP reached part of the pool — this does not confirm a general default-deny"
        m["возможна фильтрация UDP или недоступность этого пула/маршрута/ключа — один скан не доказывает ТСПУ"] = "UDP filtering or unavailability of this pool/route/key is possible — one scan does not prove TSPU"
        m["остальные результаты неоднородны, вывод о ТСПУ не подтверждён"] = "the other results are inhomogeneous, the TSPU conclusion is not confirmed"
        m["адрес не разобран"] = "address not parsed"
        m["соединение ✓"] = "connection ✓"
        m["страна в ответе не видна"] = "no country visible in the answer"
        m["проверка не показательная — оставляю прежний маршрут"] = "the check is inconclusive — keeping the previous route"
        m["сервис не отвечает через WARP, отвечает через второй выход"] = "the service does not answer via WARP, answers via the second exit"
        m["сервис не отвечает ни через WARP, ни через второй выход"] = "the service answers neither via WARP nor via the second exit"
        m["WARP отвечает; скорость сама по себе маршрут не меняет"] = "WARP answers; speed by itself does not change the route"
        m["путь не подтверждён — оставляю прежний маршрут"] = "path not confirmed — keeping the previous route"
        m["замер "] = "measurement "
        m[" · WARP через "] = " · WARP via "
        m["## Приложения по точкам (эксперимент)"] = "## Apps by endpoints (experiment)"
        m["Изнутри туннеля точки не проверялись — сравнивать нечего: включи «При подборе проверять через туннель трёх лучших точек» в «Что проверять»."] = "Endpoints were not checked from inside the tunnel — nothing to compare: enable \"During a scan check the top three endpoints through the tunnel\" in \"What to check\"."
        m["В «Что проверять» не отмечено ни одного сервиса — сравнивать нечего."] = "No service is ticked in \"What to check\" — nothing to compare."
        m["Изнутри туннеля проверена одна точка — сравнивать не с чем."] = "One endpoint checked from inside the tunnel — nothing to compare against."
        m["Точки: "] = "Endpoints: "
        m["не открылся ни через одну"] = "opened through none"
        m["≈ одинаково"] = "≈ equal"
        m["лучше "] = "better "
        m["Итог: разницы между точками нет — точку под приложение выбирать незачем. Разница бывает между выходами (WARP и второй выход) — её ловит автовыбор выхода."] = "Verdict: no difference between endpoints — no point picking an endpoint per app. Differences happen between exits (WARP and the second exit) — the automatic exit choice catches those."
        m["Итог: разница есть — "] = "Verdict: there is a difference — "
        m["если эти сервисы важнее, точку можно выбрать вручную из отчёта."] = "if these services matter more, the endpoint can be picked manually from the report."
        m["выход по приложениям не работает: Android не называет владельцев соединений "] = "per-app exit does not work: Android does not name the connection owners "
        m[" — выключено: Android не отвечает"] = " — off: Android does not answer"
        m["keepalive выключен"] = "keepalive off"
        m["нет закрывающей «>»"] = "no closing \">\""
        m["пустой тег"] = "empty tag"
        m["пустое значение"] = "empty value"
        m["нечётное число символов"] = "odd number of characters"
        m["не hex"] = "not hex"
        m["неизвестный тег"] = "unknown tag"
        m["отрицательная длина"] = "negative length"
        m["слишком длинно"] = "too long"
        m["ChaCha20-Poly1305: BouncyCastle (JCA недоступен)"] = "ChaCha20-Poly1305: BouncyCastle (JCA unavailable)"
        m["handshake не прошёл — туннель не поднят"] = "handshake failed — tunnel not up"
        m["handshake OK, туннель поднят"] = "handshake OK, tunnel up"
        m["порт закрыт: ICMP port unreachable"] = "port closed: ICMP port unreachable"
        m["точка мертва: порт закрыт (ICMP port unreachable)"] = "endpoint dead: port closed (ICMP port unreachable)"
        m["нет приватного ключа"] = "no private key"
        m["нет публичного ключа"] = "no public key"
        m["нет ключа пира"] = "no peer key"
        m["cookie reply, но cookie не расшифровался — пробую ещё раз"] = "cookie reply, but the cookie did not decrypt — trying again"
        m["сервер требует cookie — повторяю инициацию с cookie"] = "server demands a cookie — repeating the initiation with the cookie"
        m["rekey не удался"] = "rekey failed"
        m["rekey не проходит, и данных нет"] = "rekey not passing, and no data"
        m["статистика:"] = "statistics:"
        m["основной Proton недоступен — трафик блокирую, через WARP не отправляю"] = "main Proton unavailable — blocking traffic, not sending via WARP"
        m["через WARP не пускаю (иначе увидит российский адрес и запомнит регион)"] = "not letting through WARP (otherwise it sees a Russian address and remembers the region)"
        m["второй выход сейчас не работает — приложения с «Второй выход» идут через WARP, пока он не поднимется"] = "the second exit is down right now — apps with \"Second exit\" go via WARP until it comes up"
        m["диспетчер tun остановлен"] = "tun dispatcher stopped"
        m["канал второго выхода закрыт"] = "second exit channel closed"
        m[" · защита заголовков"] = " · header protection"
        m[" · хвосты"] = " · tails"
        m["HeaderProtectionKey: нужен ключ 32 байта (base64 или hex)"] = "HeaderProtectionKey: a 32-byte key needed (base64 or hex)"
        m["Канал закрыт"] = "Channel closed"
        m["Обрезан заголовок длины"] = "Length header truncated"
        m["Конец потока посередине фрейма"] = "End of stream mid-frame"
        m["раздельные маршруты"] = "split routes"
        m["нет активных"] = "none active"
        m["не удалось прочитать"] = "could not read"
        m["ключи должны быть 32 байта"] = "keys must be 32 bytes"
        m["ключ пира должен быть 32 байта"] = "peer key must be 32 bytes"
        m["TAI64N = 12 байт"] = "TAI64N = 12 bytes"
        m["обходной путь Proton здесь не поддержан"] = "the Proton detour path is not supported here"
        m["сервер не подтвердил пароль — это не Proton или ответ подменён"] = "the server did not confirm the password — this is not Proton or the answer was spoofed"
        m["код не подошёл"] = "the code did not fit"
        m["Proton: сессия уже привязана (ответ на прошлую попытку потерялся) — повторяю с новой"] = "Proton: the session is already bound (the answer to the previous attempt was lost) — retrying with a new one"
        m["список серверов не получен"] = "server list not received"
        m["Proton не сообщил срок ключа"] = "Proton did not report the key term"
        m["в ответе Proton нет UID"] = "no UID in the Proton answer"
        m["в ответе Proton нет токена"] = "no token in the Proton answer"
    }

    private fun fillExact4(m: MutableMap<String, String>) {
        m["Proton просит подтвердить, что вы не робот"] = "Proton asks to confirm you are not a robot"
        m["посредник "] = "middleman "
        m["сервис не выдал сессию"] = "the service did not issue a session"
        m["сначала сессия сервиса"] = "the service session first"
        m["зерно ключа — 32 байта"] = "key seed — 32 bytes"
        m["отрицательное число"] = "negative number"
        m["модуль SRP не сравним с 3 по модулю 8"] = "SRP modulus not ≡ 3 mod 8"
        m["модуль SRP — не безопасное простое"] = "SRP modulus is not a safe prime"
        m["модуль SRP — не простое"] = "SRP modulus is not prime"
        m["число сервера SRP вне допустимых границ"] = "SRP server number out of bounds"
        m["множитель SRP вне границ"] = "SRP multiplier out of bounds"
        m["u = 0 при заданном секрете"] = "u = 0 for the given secret"
        m["модуль SRP — не base64"] = "SRP modulus is not base64"
        m["модуль SRP без подписи"] = "SRP modulus without a signature"
        m["в модуле SRP нет подписи"] = "no signature in the SRP modulus"
        m["подпись модуля SRP оборвана"] = "SRP modulus signature truncated"
        m["после подписи модуля SRP лишние данные"] = "extra data after the SRP modulus signature"
        m["подпись модуля SRP — не base64"] = "SRP modulus signature is not base64"
        m["подпись модуля SRP не сошлась — это не Proton"] = "SRP modulus signature mismatch — this is not Proton"
        m["подпись модуля SRP повреждена"] = "SRP modulus signature corrupted"
        m["обычный"] = "regular"
        m["SoliSpirit (проверенные)"] = "SoliSpirit (verified)"
        m["секрет не разобрать"] = "cannot parse the secret"
        m["ответ TLS не подписан секретом — не MTProxy или чужой ключ"] = "the TLS answer is not signed with the secret — not MTProxy or a foreign key"
        m["Telegram ответил через прокси"] = "Telegram answered through the proxy"
        m["ответ через прокси — не от Telegram"] = "the answer through the proxy is not from Telegram"
        m["первая запись — не ServerHello"] = "first record is not a ServerHello"
        m["за ServerHello нет ChangeCipherSpec и данных"] = "no ChangeCipherSpec or data after the ServerHello"
        m["сброс"] = "reset"
        m["нет маршрута"] = "no route"
    }

    private val templates: List<Array<String>> = listOf(
        // Отзыв VPN системой (1.10.52.12).
        arrayOf(
            "VPN-приложения на телефоне: ", "VPN apps on this phone: ", "", "",
        ),
        // Зонд раздачи (1.10.52).
        arrayOf(
            "зонд раздачи: не включился (", "tethering probe: failed to start (", ")", ")",
        ),
        arrayOf(
            "зонд раздачи: слушаю (", "tethering probe: listening (",
            "); интерфейсы: ", "); interfaces: ", "", "",
        ),
        arrayOf(
            "раздача: в туннеле пакет с чужим адресом ",
            "tethering: packet with a foreign source ",
            " — трафик устройств за точкой доступа ИДЁТ через туннель, прошивка заворачивает его сама",
            " — traffic of hotspot clients IS going through the tunnel; the firmware routes it itself",
            "", "",
        ),
        arrayOf(
            "раздача: чужих пакетов уже ", "tethering: foreign packets so far: ",
            " (последний от ", " (last from ", ")", ")",
        ),
        arrayOf(
            "зонд раздачи: чужих пакетов ", "tethering probe: foreign packets: ",
            " из ", " of ",
            " (режим «", " (mode «", "») — раздача шла через туннель", "») — tethering went through the tunnel",
        ),
        arrayOf(
            "зонд раздачи: чужих пакетов нет из ", "tethering probe: no foreign packets out of ",
            " (режим «", " (mode «",
            "») — если раздача была включена, прошивка отправляет её мимо туннеля",
            "») — if tethering was on, the firmware routes it past the tunnel",
        ),
        // Сгенерировано по карте переводов (1.10.52).
        // #191
        arrayOf(
            "", "", "жив: память ", "alive: memory ", "/", "/", " МБ, нативная ", " MB, native ", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "», главный поток занят ", "\", main thread busy ", " мс", " ms",
        ),
        // #1279
        arrayOf(
            "", "", " не годится — перехожу на ", " is no good — switching to ", " (смена ", " (change ", " из ", " of ", ", без ручного нажатия; причина: ", ", without a manual tap; reason: ", ")", ")",
        ),
        // #1401
        arrayOf(
            "", "", " маршрутов: v4 ", " routes: v4 ", ", v6 ", ", v6 ", ", не разрешилось: ", ", did not resolve: ", " (", " (", ")", ")",
        ),
        // #666
        arrayOf(
            "• ", "• ", ": системный ", ": system ", "; Cloudflare ", "; Cloudflare ", "; Google ", "; Google ", " — ", " — ", "", "",
        ),
        // #191
        arrayOf(
            "", "", "жив: память ", "alive: memory ", "/", "/", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "»", "\"",
        ),
        // #1930
        arrayOf(
            "pool[", "pool[", " подсетей × ", " subnets × ", " портов, ", " ports, ", ", seed=", ", seed=", "]", "]",
        ),
        // #1981
        arrayOf(
            "", "", ": WARP ", ": WARP ", " · второй выход ", " · second exit ", " → ", " → ", "", "",
        ),
        // #1072
        arrayOf(
            "", "", " — WARP ", " — WARP ", ", второй выход ", ", second exit ", " → ", " → ", "", "",
        ),
        // #1897
        arrayOf(
            "  ", "  ", " · ", " · ", " → ", " → ", "/", "/", " ресурсов", " resources",
        ),
        // #1159
        arrayOf(
            "", "", " — ", " — ", " КБ за ", " KB in ", " мс", " ms", "", "",
        ),
        // #750
        arrayOf(
            "✓ ", "✓ ", ":", ":", "\n", "\n", " · ", " · ", " мс", " ms",
        ),
        // #1362
        arrayOf(
            "на «", "on \"", "» работала ", "\" worked ", " — начинаю с неё, а не с ", " — starting with it, not with ", "", "",
        ),
        // #1164
        arrayOf(
            "", "", ": загрузка встала (", ": download stalled (", ") — перехожу на ", ") — switching to ", "", "",
        ),
        // #39
        arrayOf(
            "", "", " + сети выбранных приложений (", " + networks of selected apps (", "): ", "): ", "", "",
        ),
        // #2056
        arrayOf(
            "", "", " за ", " in ", " мин: keepalive ", " min: keepalive ", ", ", ", ",
        ),
        // #1625
        arrayOf(
            "", "", " маршрутов (v4 ", " routes (v4 ", ", v6 ", ", v6 ", ")", ")",
        ),
        // #1401
        arrayOf(
            "", "", " маршрутов: v4 ", " routes: v4 ", ", v6 ", ", v6 ", "", "",
        ),
        // #1310
        arrayOf(
            "", "", " (шум ", " (noise ", ", данные ", ", data ", " мс", " ms",
        ),
        // #688
        arrayOf(
            "", "", ": доступно ", ": reachable ", " из ", " of ", ".", ".",
        ),
        // #301
        arrayOf(
            "• ", "• ", " · проба ", " · probe ", ": ", ": ", "\n", "\n",
        ),
        // #1992
        arrayOf(
            "- ", "- ", " (замер ", " (measured ", "): ", "): ", "", "",
        ),
        // #1779
        arrayOf(
            "↓ ", "↓ ", ", ↑ ", ", ↑ ", ", пинг ", ", ping ", "", "",
        ),
        // #1037
        arrayOf(
            "✗ ", "✗ ", ": ", ": ", " (", " (", " мс)", " ms)",
        ),
        // #2005
        arrayOf(
            "", "", " ", " ", " пак. (", " pkt (", ")", ")",
        ),
        // #1809
        arrayOf(
            "", "", " КБ с ", " KB from ", " (", " (", ")", ")",
        ),
        // #146
        arrayOf(
            "", "", " из ", " of ", " · ", " · ", "", "",
        ),
        // #1166
        arrayOf(
            "", "", ": загрузка встала (", ": download stalled (", "), других точек нет — переподключаюсь к ней же", "), no other points — reconnecting to the same one",
        ),
        // #35
        arrayOf(
            "", "", " — они идут целиком; у остальных выбранных ", " — they go entirely; the other selected ", " идут через WARP, ", " go via WARP, ",
        ),
        // #1219
        arrayOf(
            "", "", " — поднимаю последнюю рабочую конфигурацию (", " — raising the last working configuration (", ")", ")",
        ),
        // #1168
        arrayOf(
            "", "", ": через туннель нет ответа — перехожу на ", ": no answer through the tunnel — switching to ", "", "",
        ),
        // #873
        arrayOf(
            "за ", "handshake did not finish in ", " мс handshake не завершился (этап: ", " ms (stage: ", ")", ")",
        ),
        // #1904
        arrayOf(
            "  ? ", "  ? ", " — рукопожатие не повторилось (", " — the handshake did not repeat (", ")", ")",
        ),
        // #903
        arrayOf(
            "cpu ", "cpu ", " с за интервал, переподключений ", " s over the interval, reconnects ", "", "",
        ),
        // #40
        arrayOf(
            "", "", " + сети Google для видео YouTube: ", " + Google networks for YouTube video: ", "", "",
        ),
        // #1960
        arrayOf(
            " (по ", " (per ", "; основной адрес ответил «", "; the main address answered \"", "»)", "\")",
        ),
        // #1363
        arrayOf(
            "для ", "for ", " беру её проверенный шум (", " taking its proven noise (", ")", ")",
        ),
        // #1099
        arrayOf(
            "", "", " — сравню ещё раз через ", " — comparing again in ", " мин", " min",
        ),
        // #2061
        arrayOf(
            "ушло ", "", " пакетов, ответа нет ", " packets sent, no answer for ", " с", " s",
        ),
        // #1781
        arrayOf(
            "DNS ", "DNS ", " не ответил на запрос ", " did not answer the request ", "", "",
        ),
        // #240
        arrayOf(
            "DNS «", "DNS \"", "»: адреса по имени — ", "\": addresses by name — ", "", "",
        ),
        // #1963
        arrayOf(
            "", "", " (", " (", ") идёт мимо туннеля", ") goes past the tunnel",
        ),
        // #1743
        arrayOf(
            "", "", " · сайт видит страну ", " · the site sees country ", "", "",
        ),
        // #1443
        arrayOf(
            "", "", " — не проверить (", " — cannot check (", ")", ")",
        ),
        // #1360
        arrayOf(
            "", "", " ? не проверена (", " ? not checked (", ")", ")",
        ),
        // #1777
        arrayOf(
            "", "", "/", "/", " (с ошибками)", " (with errors)",
        ),
        // #66
        arrayOf(
            "", "", " маршрутов (", " routes (", ")", ")",
        ),
        // #904
        arrayOf(
            "сеть ", "network ", ", экран ", ", screen ", "", "",
        ),
        // #1036
        arrayOf(
            "HTTP ", "HTTP ", " за ", " in ", " мс", " ms",
        ),
        // #1597
        arrayOf(
            "", "", " (позиция ", " (position ", ")", ")",
        ),
        // #1434
        arrayOf(
            "HTTP ", "HTTP ", " (", " (", " мс)", " ms)",
        ),
        // #168
        arrayOf(
            "топ-", "top ", " для ", " for ", ": ", ": ",
        ),
        // #1996
        arrayOf(
            "", "", " (лучше ", " (better ", ")", ")",
        ),
        // #1807
        arrayOf(
            "HTTP ", "HTTP ", " от ", " from ", "", "",
        ),
        // #1432
        arrayOf(
            "OK ", "OK ", " (", " (", " мс)", " ms)",
        ),
        // #1790
        arrayOf(
            "", "", ",", ",", " Мбит/с", " Mbit/s",
        ),
        // #2117
        arrayOf(
            "", "", " (код ", " (code ", ")", ")",
        ),
        // #1
        arrayOf(
            "", "", " (", " (", " КБ)", " KB)",
        ),
        // #1433
        arrayOf(
            "", "", " (", " (", " мс)", " ms)",
        ),
        // #1227
        arrayOf(
            " к ", " to ", ":", ":", "", "",
        ),
        // #246
        arrayOf(
            "", "", " будет убран из списка и из следующих подборов. Его можно вернуть кнопкой «Вернуть стандартные».", " will be removed from the list and from future scans. It can be brought back with \"Restore standard\".",
        ),
        // #1214
        arrayOf(
            "", "", ": туннель выключен вручную — сам не включаю, пока не разрешён запуск после ручного выключения", ": tunnel off manually — not turning it on myself until start-after-manual-off is allowed",
        ),
        // #1325
        arrayOf(
            "", "", " мин — ищу точку с выходом за рубежом (туннель вернётся сам, а включишь экран — сразу)", " min — looking for a point with a foreign exit (the tunnel will return by itself, and if you turn the screen on — at once)",
        ),
        // #1025
        arrayOf(
            "", "", "): приложения сразу откроют новые через новую сессию, а не будут ждать таймаута", "): apps will immediately open new ones via the new session instead of waiting for a timeout",
        ),
        // #898
        arrayOf(
            "", "", ": туннель был включён, но рабочей конфигурации ещё нет — открой приложение", ": the tunnel was on, but there is no working configuration yet — open the app",
        ),
        // #1170
        arrayOf(
            "", "", ": через туннель нет ответа, других точек нет — переподключаюсь к ней же", ": no answer through the tunnel, no other points — reconnecting to the same one",
        ),
        // #1217
        arrayOf(
            "", "", ": туннель выключен вручную — сам не включаю, пока не нажмёшь «Включить»", ": tunnel off manually — not turning it on myself until you tap \"Enable\"",
        ),
        // #1218
        arrayOf(
            "", "", ": рабочей конфигурации ещё нет — открой приложение и нажми «Включить»", ": no working configuration yet — open the app and tap \"Enable\"",
        ),
        // #37
        arrayOf(
            "", "", " — браузер пока целиком: сети выбранных приложений ещё не собраны", " — browser entirely for now: networks of selected apps not built yet",
        ),
        // #2000
        arrayOf(
            "(", "(", " запросов без ответа) — приложения идут как «Само», по адресам", " requests unanswered) — apps go as \"Auto\", by addresses",
        ),
        // #1564
        arrayOf(
            "имя «", "name \"", "» для --fake-sni — латиница, цифры, точки, дефисы и ? # *", "\" for --fake-sni — Latin letters, digits, dots, hyphens and ? # *",
        ),
        // #1148
        arrayOf(
            "", "", " — интернет через туннель есть, не отвечает именно Telegram", " — internet through the tunnel works, it is Telegram that does not answer",
        ),
        // #2064
        arrayOf(
            "", "", ": второй выход сейчас не работает — пакеты придерживаю, ", ": the second exit is down right now — holding packets back, ",
        ),
        // #896
        arrayOf(
            "", "", ": туннель был включён, но разрешения на VPN больше нет", ": the tunnel was on, but the VPN permission is gone",
        ),
        // #1292
        arrayOf(
            "", "", " — подбираю новые точки сам, без нажатия (до минуты)", " — picking new points myself, without a tap (up to a minute)",
        ),
        // #895
        arrayOf(
            "", "", ": автоподъём выключен в настройках — сам не включаю", ": auto-raise is off in settings — not turning it on myself",
        ),
        // #1085
        arrayOf(
            "", "", " → Амстердам в разы длиннее; для Telegram страна ", " → Amsterdam is much longer; for Telegram the country ",
        ),
        // #1216
        arrayOf(
            "", "", ": туннель перед этим не был включён — не поднимаю", ": the tunnel was not on before — not raising it",
        ),
        // #894
        arrayOf(
            "", "", ": туннель был выключен вручную — сам не включаю", ": the tunnel was turned off manually — not turning it on myself",
        ),
        // #1098
        arrayOf(
            "", "", "; следующая проверка — как обычно, через 30 мин", "; next check — as usual, in 30 min",
        ),
        // #1939
        arrayOf(
            "", "", " вернули 2xx/3xx. Это не диагноз фильтрации", " returned 2xx/3xx. This is not a filtering diagnosis",
        ),
        // #38
        arrayOf(
            "", "", " — адреса ещё не собраны, пока весь трафик", " — addresses not built yet, all traffic for now",
        ),
        // #1479
        arrayOf(
            "", "", " — взят узел этой сети с прошлой проверки", " — took this network node from the last check",
        ),
        // #1136
        arrayOf(
            "", "", " (ночная диагностика; маршрут не меняю)", " (night diagnostics; not changing the route)",
        ),
        // #899
        arrayOf(
            "", "", ": туннель был включён — поднимаю сам", ": the tunnel was on — raising it myself",
        ),
        // #1527
        arrayOf(
            "весь ", "all of ", " идёт через туннель, как раньше", " goes through the tunnel, as before",
        ),
        // #1357
        arrayOf(
            "", "", " ✗ порт закрыт — в конец перебора", " ✗ port closed — to the end of the iteration",
        ),
        // #1924
        arrayOf(
            "", "", ": медиа Telegram может тормозить", ": Telegram media may lag",
        ),
        // #1559
        arrayOf(
            "TTL «", "TTL \"", "» — нужно число от 1 до 255", "\" — a number from 1 to 255 needed",
        ),
        // #1489
        arrayOf(
            "", "", " — взят адрес от публичного DNS", " — took the address from a public DNS",
        ),
        // #420
        arrayOf(
            "", "", " (из Russia all → 2-й выход)", " (from Russia all → 2nd exit)",
        ),
        // #1359
        arrayOf(
            " (", " (", "-й раз — в конец перебора)", "-th time — to the end of the iteration)",
        ),
        // #1962
        arrayOf(
            "", "", " не разрешился в адрес IPv4", " did not resolve to an IPv4 address",
        ),
        // #1620
        arrayOf(
            "", "", " → непредсказуемый ответ; ", " → unpredictable answer; ",
        ),
        // #1553
        arrayOf(
            "у «--", "\"--", "» значения не бывает", "\" takes no value",
        ),
        // #1273
        arrayOf(
            "", "", " — переподключаю туннель", " — reconnecting the tunnel",
        ),
        // #1478
        arrayOf(
            "", "", ": спрашиваю редиректор", ": asking the redirector",
        ),
        // #421
        arrayOf(
            "", "", " (входит в Russia all)", " (belongs to Russia all)",
        ),
        // #419
        arrayOf(
            "", "", " (в Russia all · 2-й)", " (in Russia all · 2nd)",
        ),
        // #2123
        arrayOf(
            "DoH ", "DoH ", ": посредников нет", ": no middlemen",
        ),
        // #1552
        arrayOf(
            "у «--", "\"--", "» нет значения", "\" has no value",
        ),
        // #1477
        arrayOf(
            "", "", ": как есть, повтор", ": as is, repeat",
        ),
        // #1555
        arrayOf(
            "у «-", "\"-", "» нет значения", "\" has no value",
        ),
        // #441
        arrayOf(
            "шаг «", "step \"", "» не удался: ", "\" failed: ",
        ),
        // #1323
        arrayOf(
            "(жду ", "(waiting for ", " мин тишины)", " min of silence)",
        ),
        // #2122
        arrayOf(
            "DoH ", "DoH ", ": нет ответа", ": no answer",
        ),
        // #680
        arrayOf(
            "", "", " не вернул IPv4", " returned no IPv4",
        ),
        // #755
        arrayOf(
            "", "", " — не скачался", " — did not download",
        ),
        // #1262
        arrayOf(
            "", "", " (после паузы)", " (after a pause)",
        ),
        // #912
        arrayOf(
            "ток ", "current ", " мА разряд", " mA discharge",
        ),
        // #536
        arrayOf(
            "", "", " (приложение)", " (app)",
        ),
        // #912
        arrayOf(
            "ток ", "current ", " мА заряд", " mA charging",
        ),
        // #1476
        arrayOf(
            "", "", ": как есть", ": as is",
        ),
        // #461
        arrayOf(
            "", "", " мин назад", " min ago",
        ),
        // #1792
        arrayOf(
            "", "", ", медленно", ", slow",
        ),
        // #537
        arrayOf(
            "", "", " (список)", " (list)",
        ),
        // #463
        arrayOf(
            "", "", " дн назад", " days ago",
        ),
        // #609
        arrayOf(
            "", "", " подсетей", " subnets",
        ),
        // #1793
        arrayOf(
            "", "", ", рывками", ", jerky",
        ),
        // #1358
        arrayOf(
            "", "", " ✗ молчит", " ✗ silent",
        ),
        // #916
        arrayOf(
            "/", "/", " пакетов", " packets",
        ),
        // #462
        arrayOf(
            "", "", " ч назад", " h ago",
        ),
        // #1475
        arrayOf(
            "", "", " кбит/с", " kbit/s",
        ),
        // #1772
        arrayOf(
            "", "", " Кбит/с", " kbit/s",
        ),
        // #1791
        arrayOf(
            "", "", " Мбит/с", " Mbit/s",
        ),
        // #776
        arrayOf(
            " (+", " (+", " мс)", " ms)",
        ),
        // #1207
        arrayOf(
            " за ", " in ", " мс", " ms",
        ),
        // #408
        arrayOf(
            ", ", ", ", " мс", " ms",
        ),
        // #1305
        arrayOf(
            "за ", "in ", " с", " s",
        ),
        // #1978
        arrayOf(
            "✓ ", "✓ ", " мс", " ms",
        ),
        // #2075
        arrayOf(
            "", "", " мин", " min",
        ),
        // #360
        arrayOf(
            " ", " ", " мс", " ms",
        ),
        // #712
        arrayOf(
            " до ", " until ", "", "",
        ),
        // #1670
        arrayOf(
            "код ", "code ", "", "",
        ),
        // #1009
        arrayOf(
            "шум ", "noise ", "", "",
        ),
        // #1971
        arrayOf(
            "", "", " КБ", " KB",
        ),
        // #1839
        arrayOf(
            "", "", " мс", " ms",
        ),
        // #1539
        arrayOf(
            "", "", " Б", " B",
        ),
        // #1337
        arrayOf(
            "", "", " с", " s",
        ),
        // #1428
        arrayOf(
            "      через SOCKS5: ", "      via SOCKS5: ", "", "",
        ),
        // #1427
        arrayOf(
            "      напрямую: ", "      direct: ", "", "",
        ),
        // #164
        arrayOf(
            "  почему: ", "  why: ", " — ", " — ", "", "",
        ),
        // #169
        arrayOf(
            " (выход ", " (exit ", ")", ")",
        ),
        // #1444
        arrayOf(
            " (группа ", " (group ", ")", ")",
        ),
        // #1533
        arrayOf(
            " (из них напрямую не открылись: ", " (of them failed to open directly: ", ")", ")",
        ),
        // #1076
        arrayOf(
            " (через ", " (via ", " — так выбрано)", " — chosen so)",
        ),
        // #1089
        arrayOf(
            " (через ", " (via ", ")", ")",
        ),
        // #41
        arrayOf(
            " + адреса второго выхода для браузеров и связанных приложений: ", " + second-exit addresses for browsers and related apps: ", "", "",
        ),
        // #1760
        arrayOf(
            " +данные ", " +data ", " мс", " ms",
        ),
        // #1898
        arrayOf(
            " · выход ", " · exit ", "", "",
        ),
        // #1921
        arrayOf(
            " · данные через туннель ", " · data through the tunnel ", " мс", " ms",
        ),
        // #1922
        arrayOf(
            " · изнутри открылось ", " · opened from inside ", "/", "/", "", "",
        ),
        // #72
        arrayOf(
            " · мимо туннеля оставляем ", " · keeping ", " доменов", " domains past the tunnel",
        ),
        // #2072
        arrayOf(
            " · не нужны клиенту: ", " · not needed by the client: ", "", "",
        ),
        // #2073
        arrayOf(
            " · не разобралось: ", " · could not parse: ", "", "",
        ),
        // #2069
        arrayOf(
            " · подписи I1–I5: ", " · I1–I5 signatures: ", "", "",
        ),
        // #777
        arrayOf(
            " · подсказка: ", " · hint: ", "", "",
        ),
        // #1762
        arrayOf(
            " выход ", " exit ", "", "",
        ),
        // #269
        arrayOf(
            " и ещё ", " and ", "", " more",
        ),
        // #1461
        arrayOf(
            " — лучше всего «", " — best is \"", "»", "\"",
        ),
        // #113
        arrayOf(
            " — приёмов ", " — tricks ", "", "",
        ),
        // #1402
        arrayOf(
            "# WilyScout: каналы туннелирования для «", "# WilyScout: tunneling channels for \"", "»", "\"",
        ),
        // #1403
        arrayOf(
            "# Сервер (Endpoint): ", "# Server (Endpoint): ", "", "",
        ),
        // #1267
        arrayOf(
            "(попытка ", "(attempt ", " из ", " of ", "); новая сеть или включённый экран — сразу", "); a new network or the screen on — at once",
        ),
        // #1835
        arrayOf(
            "**Лучшая конфигурация:** `", "**Best configuration:** `", "` + шум `", "` + noise `", "` → **", "` → **", "** баллов", "** points",
        ),
        // #575
        arrayOf(
            ", бекап ", ", backup ", "", "",
        ),
        // #907
        arrayOf(
            ", во второй выход (вверх): ", ", to the second exit (up): ", "", "",
        ),
        // #364
        arrayOf(
            ", выход ", ", exit ", "", "",
        ),
        // #1534
        arrayOf(
            ", не подключились никак: ", ", failed to connect at all: ", "", "",
        ),
        // #1626
        arrayOf(
            ", не разрешилось ", ", did not resolve: ", "", "",
        ),
        // #375
        arrayOf(
            ", пинг ", ", ping ", " мс", " ms",
        ),
        // #370
        arrayOf(
            ", резервная мобильной ", ", mobile backup ", "", "",
        ),
        // #369
        arrayOf(
            ", резервная Wi-Fi ", ", Wi-Fi backup ", "", "",
        ),
        // #359
        arrayOf(
            ", точка ", ", endpoint ", "", "",
        ),
        // #358
        arrayOf(
            ", фаза ", ", phase ", "", "",
        ),
        // #1532
        arrayOf(
            ", через туннель ", ", through the tunnel ", "", "",
        ),
        // #1568
        arrayOf(
            "--auto «", "--auto \"", "» — бывает torst, ssl_err, redirect, none", "\" — one of torst, ssl_err, redirect, none",
        ),
        // #1567
        arrayOf(
            "--def-ttl «", "--def-ttl \"", "» — нужно число от 1 до 255", "\" — a number from 1 to 255 needed",
        ),
        // #1565
        arrayOf(
            "--fake-tls-mod «", "--fake-tls-mod \"", "» — бывает rand, orig, msize=N", "\" — one of rand, orig, msize=N",
        ),
        // #1563
        arrayOf(
            "--oob-data «", "--oob-data \"", "» — нужен один символ (или \\xNN)", "\" — one character needed (or \\xNN)",
        ),
        // #1571
        arrayOf(
            "--timeout «", "--timeout \"", "» — секунды, от 0.5 до 30", "\" — seconds, from 0.5 to 30",
        ),
        // #1536
        arrayOf(
            "; QUIC закрыт: ", "; QUIC closed: ", " пакетов", " packets",
        ),
        // #2009
        arrayOf(
            "; автовыбор: правил ", "; auto-choice: rules ", "", "",
        ),
        // #2010
        arrayOf(
            "; во второй выход по правилам (вверх): ", "; to the second exit by rules (up): ", "", "",
        ),
        // #294
        arrayOf(
            "; выбор человека не тронут: ", "; user choice untouched: ", "", "",
        ),
        // #293
        arrayOf(
            "; отмечены в «только выбранные»: ", "; ticked in \"only selected\": ", "", "",
        ),
        // #1537
        arrayOf(
            "; повторов ", "; retries ", "", "",
        ),
        // #1535
        arrayOf(
            "; принято напрямую ", "; accepted directly ", ", через туннель ", ", through the tunnel ", "", "",
        ),
        // #478
        arrayOf(
            "; работает другой VPN (", "; another VPN is running (", ")", ")",
        ),
        // #1242
        arrayOf(
            "; с ними приложение ", "; with them the app ", " — внутри него работает ", " — inside it runs ", "", "",
        ),
        // #546
        arrayOf(
            "; списков ", "; lists ", ", напрямую ", ", direct ", "", "",
        ),
        // #1026
        arrayOf(
            "; через второй выход — оставил ", "; via the second exit — left ", "", "",
        ),
        // #1844
        arrayOf(
            "<h2>Доступность ресурсов</h2><table><thead><tr><th>ресурс</th><th>код</th><th>время</th><th>URL</th></tr></thead><tbody>", "<h2>Resource availability</h2><table><thead><tr><th>resource</th><th>code</th><th>time</th><th>URL</th></tr></thead><tbody>", "</tbody></table>", "</tbody></table>",
        ),
        // #1210
        arrayOf(
            "? проверить не вышло (", "? could not check (", ")", ")",
        ),
        // #1420
        arrayOf(
            "ByeDPI не отвечает на ", "ByeDPI does not answer on ", ": ", ": ", ". ", ". ",
        ),
        // #1416
        arrayOf(
            "ChaCha20: ", "ChaCha20: ", "+", "+", " вне 0..", " outside 0..", "", "",
        ),
        // #677
        arrayOf(
            "Cloudflare download (4 МиБ, IPv4): ", "Cloudflare download (4 MiB, IPv4): ", "; получено ", "; received ", " КБ за ", " KB in ", " мс; TTFB ", " ms; TTFB ", " мс.", " ms.",
        ),
        // #683
        arrayOf(
            "Cloudflare upload (256 КиБ, IPv4): прервано после ", "Cloudflare upload (256 KiB, IPv4): aborted after ", " байт за ", " bytes in ", " мс; ", " ms; ", ": ", ": ", ".", ".",
        ),
        // #681
        arrayOf(
            "Cloudflare upload (256 КиБ, IPv4): передано ", "Cloudflare upload (256 KiB, IPv4): sent ", " из ", " of ", " байт за ", " bytes in ", " мс; ", " ms; ",
        ),
        // #1123
        arrayOf(
            "Cloudflare trace: нет ответа (", "Cloudflare trace: no answer (", ")", ")",
        ),
        // #1129
        arrayOf(
            "DNS telegram.org через Wi-Fi-роутер: ", "telegram.org DNS via the Wi-Fi router: ", " (FakeIP sing-box/Podkop; проверяю с TLS-именем telegram.org)", " (FakeIP sing-box/Podkop; checking with the TLS name telegram.org)",
        ),
        // #1130
        arrayOf(
            "DNS telegram.org через Wi-Fi-роутер: ", "telegram.org DNS via the Wi-Fi router: ", "", "",
        ),
        // #1487
        arrayOf(
            "DNS сети отдал заглушку ", "the network DNS gave a stub ", "", "",
        ),
        // #1149
        arrayOf(
            "DNS через туннель: +", "DNS via tunnel: +", " маршрута к ", " routes to ", "", "",
        ),
        // #1422
        arrayOf(
            "DPI-блокировки: ", "DPI blocks: ", " из ", " of ", " ресурсов оживают через ByeDPI → чинится настройками обхода, endpoint WARP тут не при чём", " resources come alive through ByeDPI → fixed by bypass settings, the WARP endpoint is not the cause",
        ),
        // #1473
        arrayOf(
            "DPI: для ByeDPI на этой сети — ", "DPI: for ByeDPI on this network — ", " (помог: ", " (helped: ", ")", ")",
        ),
        // #119
        arrayOf(
            "DPI: обход в туннеле на этой сети — ", "DPI: bypass in the tunnel on this network — ", " (напрямую, мимо WARP)", " (direct, past WARP)",
        ),
        // #1468
        arrayOf(
            "DPI: проверка на сети ", "DPI: check on network ", " · ", " · ", " с · TTL ", " s · TTL ", "", "",
        ),
        // #1468
        arrayOf(
            "DPI: проверка на сети ", "DPI: check on network ", " · ", " · ", " с · TTL не меняется", " s · TTL unchanged",
        ),
        // #1468
        arrayOf(
            "DPI: проверка на сети ", "DPI: check on network ", " · ", " · ", " с · TTL меняется", " s · TTL changes",
        ),
        // #110
        arrayOf(
            "DPI: проверяю стратегию ", "DPI: checking strategy ", " на сети ", " on network ", "", "",
        ),
        // #297
        arrayOf(
            "DPI: проверка стратегии не запущена — работает другой VPN (", "DPI: strategy check not started — another VPN is running (", ")", ")",
        ),
        // #319
        arrayOf(
            "DPI: проверка не запущена — работает другой VPN (", "DPI: check not started — another VPN is running (", ")", ")",
        ),
        // #111
        arrayOf(
            "DPI: проверяю сеть ", "DPI: checking network ", "", "",
        ),
        // #1806
        arrayOf(
            "HTTP 404 от ", "HTTP 404 from ", " (связь с CDN есть)", " (CDN connectivity present)",
        ),
        // #1940
        arrayOf(
            "HTTPS baseline завершён: HTTP-ответы ", "HTTPS baseline finished: HTTP answers ", "/", "/", ", 2xx/3xx ", ", 2xx/3xx ", "; проверяю VPN отдельно", "; checking the VPN separately",
        ),
        // #1938
        arrayOf(
            "HTTPS baseline: HTTP-ответ получен от ", "HTTPS baseline: HTTP answer received from ", " из ", " of ", " контрольных endpoints; ", " control endpoints; ",
        ),
        // #2025
        arrayOf(
            "PrivateKey не разбирается как base64 или короче ", "PrivateKey does not parse as base64 or is shorter than ", " байт", " bytes",
        ),
        // #718
        arrayOf(
            "Proton: сервер ", "Proton: server ", " (", " (", ", выбран по загрузке) — конфиг готов", ", picked by load) — config ready",
        ),
        // #2116
        arrayOf(
            "Proton не принимает версию приложения ", "Proton does not accept app version ", " (", " (", ")", ")",
        ),
        // #2124
        arrayOf(
            "Proton: обходной путь — посредники от ", "Proton: detour path — middlemen from ", ": ", ": ", "", "",
        ),
        // #2113
        arrayOf(
            "Proton: версия ", "Proton: version ", " устарела — говорю как ", " is outdated — speaking as ", "", "",
        ),
        // #716
        arrayOf(
            "Proton: бесплатных серверов ", "Proton: free servers ", ", стран ", ", countries ", "", "",
        ),
        // #718
        arrayOf(
            "Proton: сервер ", "Proton: server ", " (", " (", ") — конфиг готов", ") — config ready",
        ),
        // #2107
        arrayOf(
            "Proton: список серверов (", "Proton: server list (", ") — ", ") — ", "", "",
        ),
        // #524
        arrayOf(
            "Proton: сетка вокруг кнопки — вид растянут на ", "Proton: the grid around the button — view stretched by ", " dp, кнопка прежнего размера", " dp, button size unchanged",
        ),
        // #2119
        arrayOf(
            "Proton: напрямую не отвечает — ответил посредник Proton ", "Proton: no direct answer — the Proton middleman ", " (обходной путь)", " answered (detour path)",
        ),
        // #715
        arrayOf(
            "Proton: список серверов не получен (", "Proton: server list not received (", ") — беру список приложения", ") — taking the app list",
        ),
        // #525
        arrayOf(
            "Proton: ответа нет дольше ", "Proton: no answer for over ", " мс — возвращаю обычный вид", " ms — restoring the normal look",
        ),
        // #2100
        arrayOf(
            "Proton: сессия-носитель не выдана (", "Proton: no bearer session issued (", ") — входим без неё", ") — signing in without it",
        ),
        // #1087
        arrayOf(
            "Proton: уведомление о недоступности не показалось (", "Proton: the unavailability notification did not show (", ")", ")",
        ),
        // #399
        arrayOf(
            "Proton Free: список серверов обновлён — бесплатных ", "Proton Free: server list refreshed — free: ", "", "",
        ),
        // #733
        arrayOf(
            "Proton: напоминание о сроке ключа не показалось (", "Proton: the key-expiry reminder did not show (", ")", ")",
        ),
        // #210
        arrayOf(
            "Proton: напоминание о сроке не запланировано (", "Proton: expiry reminder not scheduled (", ")", ")",
        ),
        // #480
        arrayOf(
            "Proton: список серверов обновлён — ", "Proton: server list refreshed — ", " от Proton", " from Proton",
        ),
        // #400
        arrayOf(
            "Proton Free: список серверов не обновился — ", "Proton Free: server list did not refresh — ", "", "",
        ),
        // #2105
        arrayOf(
            "Proton выдал сессию без доступа к VPN (", "Proton issued a session without VPN access (", ")", ")",
        ),
        // #721
        arrayOf(
            "Proton: просит проверку «я не робот» (", "Proton asks for a \"I am not a robot\" check (", ")", ")",
        ),
        // #710
        arrayOf(
            "Proton (сервис): бесплатных серверов ", "Proton (service): free servers ", "", "",
        ),
        // #722
        arrayOf(
            "Proton: окно проверки не открылось — ", "Proton: the check window did not open — ", "", "",
        ),
        // #2112
        arrayOf(
            "Proton ответил не JSON (HTTP ", "Proton answered non-JSON (HTTP ", ")", ")",
        ),
        // #723
        arrayOf(
            "Proton: проверка пройдена (", "Proton: check passed (", ")", ")",
        ),
        // #714
        arrayOf(
            "Proton: ключ выдан до ", "Proton: key valid until ", "", "",
        ),
        // #2121
        arrayOf(
            "Proton не отвечает (", "Proton does not answer (", ")", ")",
        ),
        // #725
        arrayOf(
            "Proton: окно — ", "Proton: window — ", "", "",
        ),
        // #2026
        arrayOf(
            "PublicKey пира не разбирается как base64 или короче ", "Peer PublicKey does not parse as base64 or is shorter than ", " байт", " bytes",
        ),
        // #1618
        arrayOf(
            "QUIC Initial + ClientHello(SNI=", "QUIC Initial + ClientHello(SNI=", "), уровень ", "), level ", "", "",
        ),
        // #1672
        arrayOf(
            "SOCKS5: прокси закрыл соединение на ", "SOCKS5: the proxy closed the connection at byte ", "-м байте из ", " of ", "", "",
        ),
        // #1657
        arrayOf(
            "SOCKS5: CONNECT отклонён, код ", "SOCKS5: CONNECT refused, code ", " (", " (", ")", ")",
        ),
        // #1671
        arrayOf(
            "SOCKS5: прокси молчит ", "SOCKS5: the proxy is silent for ", " мс — он запущен? (ByeDPI → режим прокси, порт 1080)", " ms — is it running? (ByeDPI → proxy mode, port 1080)",
        ),
        // #1660
        arrayOf(
            "SOCKS5: выбрал метод ", "SOCKS5: it chose method ", ", мы умеем только «без аутентификации»", ", we only know \"no authentication\"",
        ),
        // #1658
        arrayOf(
            "SOCKS5: не SOCKS5-ответ (версия ", "SOCKS5: not a SOCKS5 answer (version ", ")", ")",
        ),
        // #1663
        arrayOf(
            "SOCKS5: неизвестный ATYP ", "SOCKS5: unknown ATYP ", "", "",
        ),
        // #1948
        arrayOf(
            "TCP 443 к иностранным IP: ", "TCP 443 to foreign IPs: ", "/", "/", " прошли ", " passed ",
        ),
        // #1942
        arrayOf(
            "TCP connect к whitelist-доменам: ", "TCP connect to whitelist domains: ", "/", "/", " прошли (", " passed (", "); TLS/HTTP здесь не подтверждались", "); TLS/HTTP not confirmed here",
        ),
        // #2079
        arrayOf(
            "TCP-канал подключён: ", "TCP channel connected: ", " (SNI=", " (SNI=", "), TLS ", "), TLS ", "", "",
        ),
        // #762
        arrayOf(
            "Telegram: ✓ ", "Telegram: ✓ ", ":", ":", " · ", " · ", " · ", " · ", " мс", " ms",
        ),
        // #751
        arrayOf(
            "Telegram: добавляю прокси ", "Telegram: adding proxy ", ":", ":", " (", " (", ")", ")",
        ),
        // #1108
        arrayOf(
            "Telegram: ответ «Переключить» — Telegram через ", "Telegram: answer \"Switch\" — Telegram via ", " (на сутки для этой сети; станет медленнее, чем через ", " (for a day on this network; if it gets slower than via ", ", — верну через WARP)", ", I will return it via WARP)",
        ),
        // #1115
        arrayOf(
            "Telegram через WARP (", "Telegram via WARP (", ") медленнее обычного, но выше порога переключения (", ") is slower than usual but above the switch threshold (", " Кбит/с) — оставляю на WARP", " kbit/s) — keeping it on WARP",
        ),
        // #1083
        arrayOf(
            "Telegram закреплён за WARP, а выход WARP — через ", "Telegram is pinned to WARP, and the WARP exit is via ", ": медиа ", ": media ", " — предупреждаю уведомлением", " — warning with a notification",
        ),
        // #1118
        arrayOf(
            "Telegram через WARP (", "Telegram via WARP (", ") плохо загружает медиа — проверяю второй выход и автоматически переключу новые соединения, если он быстрее", ") loads media poorly — checking the second exit and will automatically switch new connections if it is faster",
        ),
        // #1090
        arrayOf(
            "Telegram: медиа снова открывается через WARP (", "Telegram: media opens via WARP again (", ") — возвращаю на штатный выход; живые соединения не переезжают", ") — returning to the regular exit; live connections do not move",
        ),
        // #1116
        arrayOf(
            "Telegram через WARP (", "Telegram via WARP (", ") плохо загружает медиа; настройте второй выход для автоматического перехода", ") loads media poorly; set up the second exit for automatic switching",
        ),
        // #1117
        arrayOf(
            "Telegram через WARP (", "Telegram via WARP (", ") плохо загружает медиа; второй выход ещё не поднят", ") loads media poorly; the second exit is not up yet",
        ),
        // #1104
        arrayOf(
            "Telegram: уведомление с вопросом не показалось (", "Telegram: the question notification did not show (", ") — спрошу на экране", ") — will ask on screen",
        ),
        // #1084
        arrayOf(
            "Telegram идёт через ", "Telegram goes via ", ": его серверы — в Амстердаме, и путь Москва → ", ": its servers are in Amsterdam, and the path Moscow → ",
        ),
        // #748
        arrayOf(
            "Telegram: поиск прокси не запущен — работает другой VPN (", "Telegram: proxy search not started — another VPN is running (", ")", ")",
        ),
        // #1097
        arrayOf(
            "Telegram: ", "Telegram: ", " — автоматически переключаю новые соединения", " — automatically switching new connections",
        ),
        // #1080
        arrayOf(
            "Telegram: сравнить со вторым выходом не вышло (", "Telegram: could not compare with the second exit (", ")", ")",
        ),
        // #753
        arrayOf(
            "Telegram: ищу прокси MTProto на сети ", "Telegram: looking for MTProto proxies on network ", "", "",
        ),
        // #749
        arrayOf(
            "Telegram: прокси найти не удалось — ", "Telegram: could not find a proxy — ", "", "",
        ),
        // #2158
        arrayOf(
            "Telegram через прокси не ответил (", "Telegram did not answer through the proxy (", ")", ")",
        ),
        // #764
        arrayOf(
            "Telegram: рабочих прокси — ", "Telegram: working proxies — ", "", "",
        ),
        // #1143
        arrayOf(
            "Telegram: соединение ✓ ", "Telegram: connection ✓ ", " мс", " ms",
        ),
        // #756
        arrayOf(
            "Telegram: списки прокси — ", "Telegram: proxy lists — ", "", "",
        ),
        // #2164
        arrayOf(
            "Telegram ответил ошибкой ", "Telegram answered with error ", "", "",
        ),
        // #1091
        arrayOf(
            "Telegram: через WARP ", "Telegram: via WARP ", ", ", ", ",
        ),
        // #1124
        arrayOf(
            "Telegram TCP ✓ ", "Telegram TCP ✓ ", " мс", " ms",
        ),
        // #1946
        arrayOf(
            "UDP-проба 0 байт к ", "0-byte UDP probe to ", ": ", ": ", "", "",
        ),
        // #350
        arrayOf(
            "WilyScout ", "WilyScout ", " · сборка ", " · build ", "", "",
        ),
        // #981
        arrayOf(
            "handshake не прошёл (инициаций: ", "handshake failed (initiations: ", "): ", "): ", "", "",
        ),
        // #2040
        arrayOf(
            "handshake за ", "handshake in ", " мс, инициаций: ", " ms, initiations: ", "", "",
        ),
        // #2059
        arrayOf(
            "handshake невозможен: ", "handshake impossible: ", "", "",
        ),
        // #2014
        arrayOf(
            "keepalive ", "keepalive ", " с", " s",
        ),
        // #2053
        arrayOf(
            "rekey не проходит (", "rekey not passing (", " раза подряд), но данные по нынешней сессии идут — ", " times in a row), but data flows on the current session — ",
        ),
        // #2048
        arrayOf(
            "rekey OK: сессия обновлена (", "rekey OK: session renewed (", "-й раз)", "th time)",
        ),
        // #2051
        arrayOf(
            "rekey не удался: ", "rekey failed: ", "", "",
        ),
        // #1371
        arrayOf(
            "startForegroundService отказал: ", "startForegroundService refused: ", ": ", ": ", "", "",
        ),
        // #922
        arrayOf(
            "startForeground не удался: ", "startForeground failed: ", "", "",
        ),
        // #923
        arrayOf(
            "startForeground отказал: ", "startForeground refused: ", "", "",
        ),
        // #956
        arrayOf(
            "tun получен: ", "tun obtained: ", " маршрутов (", " routes (", "), чтение по poll", "), poll reading",
        ),
        // #1944
        arrayOf(
            "whitelist: TCP connect 443 к ", "whitelist: TCP connect 443 to ", " = ", " = ", "/", "/", "; это не проверка HTTPS-содержимого", "; this is not an HTTPS content check",
        ),
        // #1947
        arrayOf(
            "whitelist: UDP-проба 0 байт к ", "whitelist: 0-byte UDP probe to ", " ответ=", " answer=", "; не WireGuard-handshake, молчание не доказывает блокировку", "; not a WireGuard handshake, silence does not prove a block",
        ),
        // #1949
        arrayOf(
            "whitelist: TCP 443 к иностранным IP = ", "whitelist: TCP 443 to foreign IPs = ", "/", "/", "", "",
        ),
        // #1950
        arrayOf(
            "whitelist: вердикт ", "whitelist: verdict ", " (TCP-whitelist=", " (TCP-whitelist=", ", ", ", ",
        ),
        // #1437
        arrayOf(
            "«своя» (", "\"own\" (", ")", ")",
        ),
        // #1778
        arrayOf(
            "Быстрее всех: ", "Fastest: ", " — ", " — ", ", пинг ", ", ping ", ".", ".",
        ),
        // #611
        arrayOf(
            "Весь трафик (", "All traffic (", ")", ")",
        ),
        // #1883
        arrayOf(
            "Все выбранные профили шума на этой сети замерзают (", "All selected noise profiles freeze on this network (", ") — проверяю маски: ", ") — checking masks: ", "", "",
        ),
        // #610
        arrayOf(
            "Выбранные маршруты (", "Selected routes (", ")", ")",
        ),
        // #315
        arrayOf(
            "Глобальная диагностика: ", "Global diagnostics: ", "", "",
        ),
        // #1889
        arrayOf(
            "Данные через туннель: пошли у ", "Data through the tunnel: flowing on ", " из ", " of ", " вариантов «точка + шум»", " \"endpoint + noise\" variants",
        ),
        // #1905
        arrayOf(
            "Долгая проверка данных: идут у ", "Long data check: flows on ", ", встали у ", ", stalled on ", "", "",
        ),
        // #1878
        arrayOf(
            "Живых (", "Alive (", "): ", "): ", " из ", " of ", "", "",
        ),
        // #2
        arrayOf(
            "Загрузки/", "Downloads/", "/", "/", "", "",
        ),
        // #73
        arrayOf(
            "Загрузки/", "Downloads/", "", "",
        ),
        // #1201
        arrayOf(
            "Замер второго выхода не завершён: ", "Second-exit measurement not finished: ", " ", " ", "", "",
        ),
        // #11
        arrayOf(
            "Записана версией ", "Written by version ", ".", ".",
        ),
        // #1845
        arrayOf(
            "Ключи не получены (", "Keys not obtained (", "); беру запасной аккаунт из примеров генератора.", "); taking the spare account from the generator examples.",
        ),
        // #1867
        arrayOf(
            "Ключи: ", "Keys: ", "; кандидатов: ", "; candidates: ", "", "",
        ),
        // #695
        arrayOf(
            "Контрольные TCP-проверки: белые домены ", "Control TCP checks: whitelist domains ", "; иностранный TCP ", "; foreign TCP ", "; UDP-проба ", "; UDP probe ", "; CAPTCHA-признак ", "; CAPTCHA sign ", ".", ".",
        ),
        // #1920
        arrayOf(
            "Лучший: ", "Best: ", " · ", " · ", " · ", " · ", " балла", " points",
        ),
        // #1885
        arrayOf(
            "На этой сети замерзает шум: ", "Noise freezing on this network: ", " — не проверяю его", " — skipping it",
        ),
        // #2078
        arrayOf(
            "Не удалось разрешить ", "Could not resolve ", ": ", ": ", "", "",
        ),
        // #2083
        arrayOf(
            "Некорректная длина фрейма: ", "Bad frame length: ", "", "",
        ),
        // #643
        arrayOf(
            "Обновлено точек: ", "Endpoints updated: ", ". Ранее выгруженные файлы не изменены.", ". Previously exported files unchanged.",
        ),
        // #2085
        arrayOf(
            "Ошибка чтения TCP: ", "TCP read error: ", ": ", ": ", "", "",
        ),
        // #674
        arrayOf(
            "Ошибка: ", "Error: ", ". Неполная отправка — только наблюдение, не доказательство блокировки.", ". Incomplete send — an observation only, not proof of a block.",
        ),
        // #596
        arrayOf(
            "Ошибка: ", "Error: ", "", "",
        ),
        // #2081
        arrayOf(
            "Пакет слишком велик для TCP-фрейма: ", "Packet too large for a TCP frame: ", "", "",
        ),
        // #1880
        arrayOf(
            "Подробно проверяю ", "Checking in detail ", " точек из семейств адресов: ", " endpoints from address families: ",
        ),
        // #673
        arrayOf(
            "Проба отправки данных остановилась на этапе «", "The data send probe stopped at the \"", "»: передано приложению сокета ", "\" stage: handed to the socket app ", " из ", " of ", " байт за ", " bytes in ", " мс.", " ms.",
        ),
        // #670
        arrayOf(
            "Проба отправки данных: передано приложению сокета ", "Data send probe: handed to the socket app ", " из ", " of ", " байт за ", " bytes in ", " мс; сервер вернул HTTP ", " ms; the server returned HTTP ", ".", ".",
        ),
        // #1902
        arrayOf(
            "Проверяю, не встают ли данные через секунду: вариантов ", "Checking whether data stalls after a second: variants ", "…", "…",
        ),
        // #1894
        arrayOf(
            "Проверяю внутри туннеля до ", "Checking inside the tunnel up to ", " кандидатов: ", " candidates: ",
        ),
        // #1834
        arrayOf(
            "Профиль: `", "Profile: `", "` · проверки: ", "` · checks: ", " endpoint'ов · ", " endpoints · ", " → ", " → ", "", "",
        ),
        // #1925
        arrayOf(
            "С выходом за рубежом есть ", "Exits abroad exist: ", ", но через них открылось меньше — выбрал выход через ", ", but fewer opened through them — chose the exit via ", "", "",
        ),
        // #1908
        arrayOf(
            "С шумом ", "With noise ", " данные встают через секунду, с другим идут — такие варианты (", " data stalls after a second, with other noise it flows — such variants (", ") в очередь не беру", ") are not queued",
        ),
        // #694
        arrayOf(
            "Сводка WilyScout: ", "WilyScout summary: ", ".", ".",
        ),
        // #142
        arrayOf(
            "Своя (из поля, не сохранена) — ", "Own (from the field, unsaved) — ", "", "",
        ),
        // #143
        arrayOf(
            "Своя — ", "Own — ", "", "",
        ),
        // #1114
        arrayOf(
            "Сейчас Telegram через второй выход; проверяю WARP через ", "Telegram is currently via the second exit; checking WARP via ", " и верну новые соединения, когда медиа снова заработает", " and will return new connections when media works again",
        ),
        // #1373
        arrayOf(
            "Сервис сравнения маршрута не запустился: ", "The route comparison service did not start: ", " ", " ", "", "",
        ),
        // #633
        arrayOf(
            "Создан WARP", "Created WARP", "", "",
        ),
        // #651
        arrayOf(
            "Сохранено: ", "Saved: ", "", "",
        ),
        // #1203
        arrayOf(
            "Сравнение: не удалось передать итог из процесса VPN: ", "Comparison: could not pass the result from the VPN process: ", " ", " ", "", "",
        ),
        // #1204
        arrayOf(
            "Сравнение маршрутов — ", "Route comparison — ", ": ", ": ", "", "",
        ),
        // #299
        arrayOf(
            "Сравнение маршрутов: старт, проб на маршрут ", "Route comparison: start, probes per route ", "; маршруты: ", "; routes: ",
        ),
        // #1374
        arrayOf(
            "Сравнение: не удалось сохранить ошибку запуска сервиса: ", "Comparison: could not save the service start error: ", "", "",
        ),
        // #300
        arrayOf(
            "Сравнение маршрутов: ", "Route comparison: ", " — пропущено человеком", " — skipped by the user",
        ),
        // #304
        arrayOf(
            "Сравнение маршрутов: шаг «", "Route comparison: step \"", "» — ждём человека", "\" — waiting for the user",
        ),
        // #1426
        arrayOf(
            "Сравнение «напрямую vs через ", "Comparison \"direct vs via ", "»", "\"",
        ),
        // #307
        arrayOf(
            "Сравнение маршрутов: ", "Route comparison: ", "", "",
        ),
        // #308
        arrayOf(
            "Сравнение: ", "Comparison: ", "", "",
        ),
        // #1928
        arrayOf(
            "Сравнил профилей шума: ", "Noise profiles compared: ", " (", " (", ") — победил ", ") — the winner: ", "", "",
        ),
        // #105
        arrayOf(
            "Стратегия ", "Strategy ", " открывает: ", " opens: ", "", "",
        ),
        // #106
        arrayOf(
            "Стратегия ", "Strategy ", " на этой сети ничего не открывает.", " opens nothing on this network.",
        ),
        // #615
        arrayOf(
            "Текущая: ", "Current: ", " · ", " · ", "", "",
        ),
        // #1896
        arrayOf(
            "Туннель не поднялся (", "The tunnel did not come up (", ") — пропускаю проверку изнутри.", ") — skipping the inside check.",
        ),
        // #1997
        arrayOf(
            "Туннель подключается к ", "The tunnel connects to ", "; ", "; ",
        ),
        // #244
        arrayOf(
            "Удалить шум ", "Remove noise ", " из списка", " from the list",
        ),
        // #1911
        arrayOf(
            "Эвристический режим: ", "Heuristic mode: ", " endpoint'ов, TLS+UDP", " endpoints, TLS+UDP",
        ),
        // #736
        arrayOf(
            "аварийный экран (", "crash screen (", "): ", "): ", "", "",
        ),
        // #1073
        arrayOf(
            "автовыбор выхода: ", "exit auto-select: ", " — через ", " — via ", " (", " (", "); туда идут новые соединения, идущие не рвутся", "); new connections go there, running ones are not torn",
        ),
        // #1074
        arrayOf(
            "автовыбор выхода: ", "exit auto-select: ", " — снова как «Само», через WARP (", " — as \"Auto\" again, via WARP (", ")", ")",
        ),
        // #1063
        arrayOf(
            "автовыбор выхода: замер не удался (", "exit auto-select: measurement failed (", " ", " ", ")", ")",
        ),
        // #1265
        arrayOf(
            "автопереподключение приостановлено: ", "auto-reconnect paused: ", " попыток за 10 минут", " attempts in 10 minutes",
        ),
        // #900
        arrayOf(
            "автоподъём (", "auto-raise (", ") не удался: ", ") failed: ", " ", " ", "", "",
        ),
        // #1375
        arrayOf(
            "автоподъём: сервис не запустился: ", "auto-raise: the service did not start: ", " ", " ", "", "",
        ),
        // #1782
        arrayOf(
            "адрес ", "address ", " не открылся под именем ", " did not open under the name ", "", "",
        ),
        // #747
        arrayOf(
            "адрес ", "address ", " не попал во второй выход — обновите адреса", " did not make it into the second exit — refresh the addresses",
        ),
        // #1797
        arrayOf(
            "адрес не разобран: ", "address not parsed: ", "", "",
        ),
        // #1455
        arrayOf(
            "адрес не узнать: ", "address unknown: ", "", "",
        ),
        // #1529
        arrayOf(
            "адрес ", "address ", " мин тоже", " min too",
        ),
        // #412
        arrayOf(
            "адресов: ", "addresses: ", "", "",
        ),
        // #52
        arrayOf(
            "активен VPN: ", "active VPN: ", " · ", " · ", "", "",
        ),
        // #56
        arrayOf(
            "базовые замеры: ", "baseline measurements: ", "", "",
        ),
        // #783
        arrayOf(
            "байт вверх/вниз: ", "bytes up/down: ", " / ", " / ", ", попыток handshake: ", ", handshake attempts: ", "", "",
        ),
        // #1916
        arrayOf(
            "балл: ", "score: ", "", "",
        ),
        // #506
        arrayOf(
            "бекап: восстановлено из «", "backup: restored from \"", "» — ", "\" — ", "", "",
        ),
        // #494
        arrayOf(
            "бекап: сохранён — ", "backup: saved — ", ", ", ", ", " КБ", " KB",
        ),
        // #496
        arrayOf(
            "бекап: сохранён через «Сохранить как» — ", "backup: saved via \"Save as\" — ", "", "",
        ),
        // #502
        arrayOf(
            "бекап: «", "backup: \"", "» — не бекап WilyScout", "\" — not a WilyScout backup",
        ),
        // #501
        arrayOf(
            "бекап: «", "backup: \"", "» не прочитался — ", "\" could not be read — ",
        ),
        // #505
        arrayOf(
            "бекап: «", "backup: \"", "» не восстановился", "\" did not restore",
        ),
        // #497
        arrayOf(
            "бекап: «Сохранить как» — ", "backup: \"Save as\" — ", "", "",
        ),
        // #503
        arrayOf(
            "бекап: выбран файл «", "backup: file \"", "»", "\" chosen",
        ),
        // #500
        arrayOf(
            "бекап: «", "backup: \"", "» — ", "\" — ",
        ),
        // #1425
        arrayOf(
            "блокировок не видно: ", "no blocks seen: ", "/", "/", " ресурсов открыты и напрямую, и через прокси", " resources open both directly and via the proxy",
        ),
        // #332
        arrayOf(
            "быстрое включение: подключаюсь к известной точке ", "quick connect: connecting to the known endpoint ", " без подбора — ", " without a scan — ",
        ),
        // #2035
        arrayOf(
            "в tun: ", "into tun: ", ": ", ": ", "", "",
        ),
        // #1387
        arrayOf(
            "в ключе ", "in the key: ", " — второй выход понимает только AmneziaWG и WireGuard: остальные протоколы переносят соединения, а не пакеты", " — the second exit understands only AmneziaWG and WireGuard: other protocols forward connections, not packets",
        ),
        // #2102
        arrayOf(
            "в ответе Proton нет поля ", "the Proton answer has no field ", "", "",
        ),
        // #902
        arrayOf(
            "в процессе остался прежний экземпляр сервиса ", "a previous service instance remains in the process ", " — закрываю его", " — closing it",
        ),
        // #841
        arrayOf(
            "в состоянии ", "in state ", "", "",
        ),
        // #759
        arrayOf(
            "в списках ", "in lists ", ", проверено ", ", checked ", ": до Telegram — ", ": to Telegram — ", ", ", ", ",
        ),
        // #740
        arrayOf(
            "в списке серверов Proton нет бесплатных (", "no free ones in the Proton server list (", ")", ")",
        ),
        // #1335
        arrayOf(
            "в этом цикле молчала и точка, что поднялась (", "this cycle was silent also for the point that came up (", "), — молчала сеть, порядок перебора не трогаю", ") — the network was silent, not touching the iteration order",
        ),
        // #79
        arrayOf(
            "версия: ", "version: ", " (код ", " (code ", ")", ")",
        ),
        // #1562
        arrayOf(
            "версия «", "version \"", "» для --tlsminor — нужно число от 1 до 255", "\" for --tlsminor — a number from 1 to 255 needed",
        ),
        // #1541
        arrayOf(
            "версия записи 3.", "record version 3.", "", "",
        ),
        // #34
        arrayOf(
            "весь трафик выбранных приложений вместо «", "all traffic of selected apps instead of \"", "»: на «Второй выход» стоят ", "\": \"Second exit\" is set for ",
        ),
        // #55
        arrayOf(
            "внимание: ", "warning: ", " — отключи VPN в настройках, иначе базовые проверки будут кривыми", " — turn the VPN off in settings, or the baseline checks will be skewed",
        ),
        // #782
        arrayOf(
            "время: ", "time: ", "", "",
        ),
        // #561
        arrayOf(
            "все приложения, кроме ", "all apps except ", "", "",
        ),
        // #1344
        arrayOf(
            "все точки промолчали с текущим шумом — до полного подбора пробую шум ", "all points silent with the current noise — trying noise ", " на ", " on ", "", " before the full scan",
        ),
        // #431
        arrayOf(
            "все точки молчат, но ", "all endpoints silent, but ", " работал меньше минуты назад — ", " worked less than a minute ago — ",
        ),
        // #544
        arrayOf(
            "все, кроме выбранных (", "all except selected (", ")", ")",
        ),
        // #382
        arrayOf(
            "все, кроме ", "all except ", "", "",
        ),
        // #1496
        arrayOf(
            "встало после ", "stalled after ", " КБ (тишина ", " KB (silence ", " с)", " s)",
        ),
        // #483
        arrayOf(
            "второй выход: ключ AmneziaVPN (", "second exit: AmneziaVPN key (", ") — ", ") — ", ", сервер «", ", server \"", "»", "\"",
        ),
        // #481
        arrayOf(
            "второй выход: Proton кнопкой (", "second exit: Proton by button (", ") — ", ") — ", ", страна ", ", country ", "", "",
        ),
        // #988
        arrayOf(
            "второй выход снова работает: ", "second exit works again: ", " (с ", " (on retry ", "-го повтора) — его сайты и приложения снова идут через него", ") — its sites and apps go through it again",
        ),
        // #406
        arrayOf(
            "второй выход: адресов ", "second exit: ", " в таблице не было — добавил ", " addresses were missing from the table — added ", ", проверяю ещё раз", ", checking again",
        ),
        // #997
        arrayOf(
            "второй выход: серверы снова не ответили (повтор ", "second exit: servers did not answer again (retry ", ") — следующий через ", ") — next in ", "", "",
        ),
        // #1220
        arrayOf(
            "второй выход: Proton Free, автопоиск — ", "second exit: Proton Free, auto-search — ", " серверов, первый ", " servers, first ", "", "",
        ),
        // #996
        arrayOf(
            "второй выход: серверы не ответили — ", "second exit: servers did not answer — ", "; повторю сам через ", "; retrying myself in ", "", "",
        ),
        // #998
        arrayOf(
            "второй выход: пробую снова (повтор ", "second exit: trying again (retry ", ") — начинаю с ", ") — starting with ", "}", "",
        ),
        // #1000
        arrayOf(
            "второй выход: сессия на ", "second exit: the session on ", " закончилась — подключаю ", " ended — connecting ", "", "",
        ),
        // #999
        arrayOf(
            "второй выход: ", "second exit: ", " не пропускает данные — подключаю ", " does not pass data — connecting ", "", "",
        ),
        // #1002
        arrayOf(
            "второй выход остановлен: прошло ", "second exit stopped: ", " вверх / ", " up / ", " вниз", " down passed",
        ),
        // #484
        arrayOf(
            "второй выход: ключ vpn:// (", "second exit: the vpn:// key (", ") не подошёл — ", ") did not fit — ", "", "",
        ),
        // #491
        arrayOf(
            "второй выход: конфиг из файла (", "second exit: config from file (", ", сервер ", ", server ", ")", ")",
        ),
        // #1001
        arrayOf(
            "второй выход: ", "second exit: ", " не ответил — пробую ", " did not answer — trying ", "", "",
        ),
        // #954
        arrayOf(
            "второй выход: ", "second exit: ", " подсетей, сервер ", " subnets, server ", "", "",
        ),
        // #1095
        arrayOf(
            "второй выход быстрее (", "the second exit is faster (", ": ", ": ", ")", ")",
        ),
        // #985
        arrayOf(
            "второй выход (", "second exit (", "): ", "): ", "", "",
        ),
        // #1248
        arrayOf(
            "второй выход не работал — пакетов «только второй выход» придержано: ", "second exit was down — held \"second-exit-only\" packets: ", " (в WARP не пускал)", " (did not let them into WARP)",
        ),
        // #291
        arrayOf(
            "второй выход по умолчанию: ", "second exit by default: ", " — целиком через второй выход", " — entirely via the second exit",
        ),
        // #290
        arrayOf(
            "второй выход по умолчанию: выбор человека не тронут — ", "second exit by default: the user choice untouched — ", "", "",
        ),
        // #744
        arrayOf(
            "второй выход: разворачиваю ", "second exit: expanding ", " сайтов в адреса через DoH…", " sites into addresses via DoH…",
        ),
        // #1173
        arrayOf(
            "второй выход: адреса обновлены на лету — ", "second exit: addresses updated on the fly — ", " подсетей", " subnets",
        ),
        // #491
        arrayOf(
            "второй выход: конфиг из файла (Proton, сервер ", "second exit: config from file (Proton, server ", ")", ")",
        ),
        // #491
        arrayOf(
            "второй выход: конфиг из файла (свой, сервер ", "second exit: config from file (own, server ", ")", ")",
        ),
        // #1223
        arrayOf(
            "второй выход: адрес сервера ", "second exit: server address ", " не найден", " not found",
        ),
        // #409
        arrayOf(
            "второй выход: адреса обновлены сами — ", "second exit: addresses self-refreshed — ", "", "",
        ),
        // #410
        arrayOf(
            "второй выход: адреса не обновились — ", "second exit: addresses did not refresh — ", "", "",
        ),
        // #987
        arrayOf(
            "второй выход поднят: ", "second exit up: ", "", "",
        ),
        // #277
        arrayOf(
            "второй выход: ", "second exit: ", "", "",
        ),
        // #994
        arrayOf(
            "второй: ", "second: ", "", "",
        ),
        // #436
        arrayOf(
            "выбранная точка ", "the chosen endpoint ", " не поднялась — работает ", " did not come up — ", "", " works",
        ),
        // #151
        arrayOf(
            "выбранный шум замерзает на этой сети — для подбора беру маски: ", "the chosen noise freezes on this network — taking masks for the scan: ", "", "",
        ),
        // #414
        arrayOf(
            "выбран сохранённый собственный профиль: ", "saved own profile selected: ", "", "",
        ),
        // #1429
        arrayOf(
            "вывод: ", "verdict: ", "", "",
        ),
        // #2006
        arrayOf(
            "выход по приложениям: запросов владельца ", "app exit: owner requests ", " (не названо ", " (unnamed ", "), в среднем ", "), avg ", " мкс, ", " µs, ",
        ),
        // #472
        arrayOf(
            "выход приложения: Telegram — правило одно на всех клиентов (", "app exit: Telegram — one rule for all clients (", "): ", "): ", "", "",
        ),
        // #1056
        arrayOf(
            "выход по приложениям: ", "per-app exit: ", "; нет на телефоне: ", "; not on the phone: ", "", "",
        ),
        // #473
        arrayOf(
            "выход приложения: ", "app exit: ", " — ", " — ", "", "",
        ),
        // #1059
        arrayOf(
            "выход по приложениям: ", "per-app exit: ", " — только через второй выход: если он ляжет, приложение подождёт его, а через WARP не пойдёт (TikTok запоминает регион по адресу)", " — second exit only: if it goes down, the app will wait for it and will not go via WARP (TikTok remembers the region by address)",
        ),
        // #2004
        arrayOf(
            "выход по приложениям: ", "app exit: ", " — всегда через WARP, второй выход для него выключен (так выбрано)", " — always via WARP, the second exit is off for it (as chosen)",
        ),
        // #2001
        arrayOf(
            "выход по приложениям: ", "app exit: ", " — целиком и только через второй выход (так выбрано): ", " — entirely and only via the second exit (as chosen): ",
        ),
        // #1040
        arrayOf(
            "выход WARP через ", "WARP exit via ", ": там медиа Telegram и часть сайтов режут фильтры", ": Telegram media and some sites are cut by filters there",
        ),
        // #2003
        arrayOf(
            "выход по приложениям: ", "app exit: ", " — целиком через второй выход (так выбрано)", " — entirely via the second exit (as chosen)",
        ),
        // #1055
        arrayOf(
            "выход по приложениям: выбранных приложений нет на телефоне (", "per-app exit: selected apps are not on the phone (", ")", ")",
        ),
        // #966
        arrayOf(
            "выход по приложениям: не включился (", "per-app exit: did not turn on (", ") — у всех «Само»", ") — all \"Auto\"",
        ),
        // #152
        arrayOf(
            "выход на этой сети был через ", "the exit on this network was via ", " — ", " — ",
        ),
        // #1056
        arrayOf(
            "выход по приложениям: ", "per-app exit: ", "", "",
        ),
        // #1414
        arrayOf(
            "выходной буфер ", "output buffer ", "+", "+", " вне 0..", " outside 0..", "", "",
        ),
        // #1010
        arrayOf(
            "данные не идут через ", "data does not flow via ", " (", " (", "): пошли и встали — первый ответ за ", "): started then stalled — first answer in ", " мс, ", " ms, ",
        ),
        // #1767
        arrayOf(
            "данные встали: первый ответ за ", "data stalled: first answer in ", " мс, дальше тишина (", " ms, then silence (", " из ", " of ", ")", ")",
        ),
        // #1012
        arrayOf(
            "данные не идут через ", "data does not flow via ", " (", " (", "): рукопожатие есть, а за ", "): handshake present, but for ", " с ", " s ",
        ),
        // #1766
        arrayOf(
            "данные идут: ответов ", "data flows: answers ", " из ", " of ", ", первый за ", ", first in ", " мс", " ms",
        ),
        // #1451
        arrayOf(
            "данные встают после ~", "data stalls after ~", " КБ — так режут зарубежные хостинги; приёмы не помогают", " KB — that is how foreign hostings are cut; tricks do not help",
        ),
        // #1006
        arrayOf(
            "данные идут: первый ответ через туннель за ", "data flows: first answer through the tunnel in ", " мс, поздний тоже пришёл", " ms, the late one arrived too",
        ),
        // #1967
        arrayOf(
            "данные встали посреди ответа (", "data stalled mid-response (", " КБ)", " KB)",
        ),
        // #1784
        arrayOf(
            "данные встали после ", "data stalled after ", " КБ", " KB",
        ),
        // #1765
        arrayOf(
            "данных нет: ", "no data: ", " запросов без ответа", " requests unanswered",
        ),
        // #1043
        arrayOf(
            "диагностика VK: vk.ru — ", "VK diagnostics: vk.ru — ", "; api.vk.com — ", "; api.vk.com — ", "", "",
        ),
        // #1120
        arrayOf(
            "диагностика Wi-Fi: не удалось поставить ночную проверку (", "Wi-Fi diagnostics: could not schedule the night check (", ")", ")",
        ),
        // #1413
        arrayOf(
            "диапазон ", "range ", "+", "+", " вне 0..", " outside 0..", "", "",
        ),
        // #2021
        arrayOf(
            "длина «", "length \"", "» — не число", "\" is not a number",
        ),
        // #1350
        arrayOf(
            "дозор остановлен: ", "watchdog stopped: ", " ", " ", "", "",
        ),
        // #973
        arrayOf(
            "дозор выключен: сессия оборвалась через ", "watchdog off: the session broke ", " с после пробы", " s after the probe",
        ),
        // #2007
        arrayOf(
            "дольше всего ", "slowest ", " мкс; пакетов через второй выход по правилу ", " µs; packets via the second exit by rule ", ", ", ", ",
        ),
        // #541
        arrayOf(
            "доменов: ", "domains: ", "", "",
        ),
        // #1644
        arrayOf(
            "домены: ", "domains: ", ", подсети: ", ", subnets: ", "", "",
        ),
        // #322
        arrayOf(
            "доступность через туннель: открылось ", "availability through the tunnel: opened ", " из ", " of ", "", "",
        ),
        // #321
        arrayOf(
            "доступность: проверяю через туннель ", "availability: checking through the tunnel ", "", "",
        ),
        // #2002
        arrayOf(
            "если второй выход ляжет, ", "if the second exit goes down, ", " подождёт его, через WARP не пойдёт", " will wait for it, it will not go via WARP",
        ),
        // #1544
        arrayOf(
            "если не вышло (", "if it fails (", "): ", "): ", "", "",
        ),
        // #191
        arrayOf(
            "жив: память ", "alive: memory ", "/", "/", " МБ, нативная ", " MB, native ", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "», главный поток занят ", "\", main thread busy ", " мс", " ms",
        ),
        // #191
        arrayOf(
            "жив: память ", "alive: memory ", "/", "/", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "», главный поток занят ", "\", main thread busy ", " мс", " ms",
        ),
        // #191
        arrayOf(
            "жив: память ", "alive: memory ", "/", "/", " МБ, нативная ", " MB, native ", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "»", "\"",
        ),
        // #191
        arrayOf(
            "жив: память ", "alive: memory ", "/", "/", " МБ, потоков ", " MB, threads ", ", шаг «", ", step \"", "»", "\"",
        ),
        // #1581
        arrayOf(
            "за пределами очереди: ", "beyond the queue: ", "+", "+", " > ", " > ", "", "",
        ),
        // #1160
        arrayOf(
            "загрузка встала: ", "download stalled: ", "", "", "", "",
        ),
        // #1165
        arrayOf(
            "загрузка через туннель встала — переход на ", "download through the tunnel stalled — switching to ", "", "",
        ),
        // #371
        arrayOf(
            "загрузка встаёт (", "download stalls (", " КБ)", " KB)",
        ),
        // #1153
        arrayOf(
            "замер скорости не удался: ", "speed measurement failed: ", " ", " ", "", "",
        ),
        // #1158
        arrayOf(
            "замер скорости (", "speed measurement (", ", ", ", ", "): ", "): ",
        ),
        // #1151
        arrayOf(
            "замер скорости: ", "speed measurement: ", " — повторю через 5 с", " — retrying in 5 s",
        ),
        // #1583
        arrayOf(
            "запись обрезана: ", "record truncated: ", " > ", " > ", "", "",
        ),
        // #2163
        arrayOf(
            "запись TLS не того вида: ", "TLS record of the wrong kind: ", "", "",
        ),
        // #1540
        arrayOf(
            "запись TLS ", "TLS record ", "", "",
        ),
        // #1801
        arrayOf(
            "запрос не ушёл: ", "request did not go out: ", "", "",
        ),
        // #910
        arrayOf(
            "заряд ", "charge ", "% (", "% (", "% за интервал)", "% over the interval)",
        ),
        // #909
        arrayOf(
            "заряд ", "charge ", "%", "%",
        ),
        // #439
        arrayOf(
            "изменено: ", "changed: ", " (не применено)", " (not applied)",
        ),
        // #914
        arrayOf(
            "израсходовано ", "used ", " мА·ч", " mA·h",
        ),
        // #1542
        arrayOf(
            "имя в фейке ", "name in the fake: ", "", "",
        ),
        // #1612
        arrayOf(
            "имя сайта для пакета «как Chrome»: «", "site name for the \"like Chrome\" packet: \"", "»", "\"",
        ),
        // #1661
        arrayOf(
            "имя хоста длиннее 255 байт: ", "host name longer than 255 bytes: ", "", "",
        ),
        // #1139
        arrayOf(
            "интернет ✓ ", "internet ✓ ", " мс", " ms",
        ),
        // #1617
        arrayOf(
            "как Chrome: первый пакет QUIC к ", "like Chrome: first QUIC packet to ", ", ", ", ", " байт", " bytes",
        ),
        // #61
        arrayOf(
            "каналы: ", "channels: ", " (", " (", " маршрутов)", " routes)",
        ),
        // #1481
        arrayOf(
            "кластер ", "cluster ", "", "",
        ),
        // #1410
        arrayOf(
            "ключ X25519: нужно 32 байта, а пришло ", "X25519 key: 32 bytes needed, got ", "", "",
        ),
        // #6
        arrayOf(
            "ключей ", "keys ", "", "",
        ),
        // #1355
        arrayOf(
            "контроль: текущая ", "control: current ", " с нового порта тоже молчит, а туннель на ней жив — ", " from a new port is silent too, but the tunnel on it is alive — ",
        ),
        // #1352
        arrayOf(
            "контроль: текущая ", "control: current ", " с нового порта ✓", " from a new port ✓",
        ),
        // #433
        arrayOf(
            "контрольная попытка удалась: ", "control attempt succeeded: ", "", "",
        ),
        // #432
        arrayOf(
            "контрольная попытка через ", "control attempt in ", " с", " s",
        ),
        // #158
        arrayOf(
            "конфиг записан: ", "config written: ", " · ", " · ", "", "",
        ),
        // #450
        arrayOf(
            "конфиг обновлён на работающую точку: ", "config updated to a working endpoint: ", "", "",
        ),
        // #940
        arrayOf(
            "конфиг получен (", "config received (", " байт)", " bytes)",
        ),
        // #1556
        arrayOf(
            "лишнее «", "extra \"", "» — ожидался ключ, например --split 1+s", "\" — an option was expected, e.g. --split 1+s",
        ),
        // #1019
        arrayOf(
            "маршруты — нынешние из «Маршрутов» (", "routes — current from \"Routes\" (", "), а не из сохранённого конфига (", "), not from the saved config (", ")", ")",
        ),
        // #69
        arrayOf(
            "маршруты: ", "routes: ", " списков «туннелируем», ", " \"tunnel\" lists, ", " «держим напрямую», резолвим DoH…", " \"keep direct\", resolving via DoH…",
        ),
        // #423
        arrayOf(
            "маршруты — ", "routes — ", "", "",
        ),
        // #772
        arrayOf(
            "маршруты: ", "routes: ", "", "",
        ),
        // #1874
        arrayOf(
            "маска ", "mask ", " дала ", " gave ", " из ", " of ", " — пробую ", " — trying ", " по ", " across ", " точкам…", " endpoints…",
        ),
        // #1813
        arrayOf(
            "медиа рывками: пауза ", "media jerky: pause ", " с при ", " s at ", "", "",
        ),
        // #1096
        arrayOf(
            "медиа через WARP не отвечает, второй выход загрузил данные (", "media via WARP does not answer, the second exit downloaded data (", ")", ")",
        ),
        // #1094
        arrayOf(
            "медиа через WARP сильно тормозит (", "media via WARP lags badly (", "), ", "), ",
        ),
        // #1812
        arrayOf(
            "медиа тормозит: ", "media lags: ", "", "",
        ),
        // #1811
        arrayOf(
            "медиа ✓ ", "media ✓ ", "", "",
        ),
        // #1365
        arrayOf(
            "медленная мобильная связь (", "slow mobile (", "): ", "): ", "", "",
        ),
        // #1339
        arrayOf(
            "медленный повтор ", "slow retry ", " из ", " of ", "", "",
        ),
        // #1266
        arrayOf(
            "медленный режим: повторю через ", "slow mode: retrying in ", " ", " ",
        ),
        // #2098
        arrayOf(
            "метка DNS: «", "DNS mark: \"", "»", "\"",
        ),
        // #1780
        arrayOf(
            "метка имени: ", "name mark: ", "", "",
        ),
        // #1364
        arrayOf(
            "мобильная связь: ", "mobile: ", " → ", " → ", "", "",
        ),
        // #178
        arrayOf(
            "мобильная сеть получена: ", "mobile network acquired: ", " — проверяю точки через неё, не уходя с Wi-Fi", " — checking endpoints through it without leaving Wi-Fi",
        ),
        // #915
        arrayOf(
            "модем ", "modem ", "", "",
        ),
        // #2136
        arrayOf(
            "модуль SRP не 2048 бит (", "SRP modulus not 2048 bit (", ")", ")",
        ),
        // #2140
        arrayOf(
            "модуль SRP не 256 байт (", "SRP modulus not 256 bytes (", ")", ")",
        ),
        // #270
        arrayOf(
            "мои сайты: ", "my sites: ", " → ", " → ", " маршрутов", " routes",
        ),
        // #943
        arrayOf(
            "мусор ", "junk ", "/", "/", "/", "/", ", MTU ", ", MTU ", "", "",
        ),
        // #1497
        arrayOf(
            "на запрос нет ответа (тишина ", "no answer to the request (silence ", " с)", " s)",
        ),
        // #2156
        arrayOf(
            "на приветствие TLS нет ответа MTProxy (", "no MTProxy answer to the TLS greeting (", ")", ")",
        ),
        // #1348
        arrayOf(
            "на сети «", "on network \"", "» работала ", "\" worked ", " — она в переборе вторая", " — it is second in the iteration",
        ),
        // #1020
        arrayOf(
            "на этой сети шум ", "on this network noise ", " замерзает — подключаюсь к ", " freezes — connecting to ", " с шумом ", " with noise ", "", "",
        ),
        // #1015
        arrayOf(
            "на этой сети шум ", "on this network noise ", " замерзает — следующая попытка с шумом ", " freezes — the next attempt with noise ", "", "",
        ),
        // #1017
        arrayOf(
            "на этой сети шум ", "on this network noise ", " замерзает — следующий подъём с шумом ", " freezes — the next raise with noise ", "", "",
        ),
        // #149
        arrayOf(
            "на этой сети замерзает шум: ", "noise freezing on this network: ", " — подбор его пропустит", " — the scan will skip it",
        ),
        // #137
        arrayOf(
            "настройка «стратегия обхода DPI»: ", "setting \"DPI bypass strategy\": ", " — ", " — ", "", "",
        ),
        // #242
        arrayOf(
            "настройка «", "setting \"", "»: ", "\": ", "", "",
        ),
        // #136
        arrayOf(
            "настройка «стратегия обхода DPI»: для всех — ", "setting \"DPI bypass strategy\": for all — ", "", "",
        ),
        // #862
        arrayOf(
            "настройки сервиса не записаны: ", "service settings not written: ", "", "",
        ),
        // #242
        arrayOf(
            "настройка «", "setting \"", "»: выключена", "\": off",
        ),
        // #242
        arrayOf(
            "настройка «", "setting \"", "»: включена", "\": on",
        ),
        // #3
        arrayOf(
            "настроек ", "settings ", "", "",
        ),
        // #861
        arrayOf(
            "начальные экраны: «", "initial screens: \"", "» — закрытие ", "\" — closing ", " мс, продолжение ", " ms, continuing ", " мс", " ms",
        ),
        // #513
        arrayOf(
            "начальные экраны: приложения — «Сохранить», только выбранные (", "welcome screens: apps — \"Save\", only selected (", "): ", "): ",
        ),
        // #854
        arrayOf(
            "начальные экраны: приложения не сохранились — ", "initial screens: apps not saved — ", "", "",
        ),
        // #511
        arrayOf(
            "начальные экраны: пройдены — ", "welcome screens: done — ", "", "",
        ),
        // #860
        arrayOf(
            "начальные экраны: ", "initial screens: ", " — ", " — ",
        ),
        // #676
        arrayOf(
            "не засчитан (", "not counted (", ")", ")",
        ),
        // #1161
        arrayOf(
            "не мерил — ", "did not measure — ", "", "",
        ),
        // #1453
        arrayOf(
            "не отвечает на подключение (", "does not answer the connection (", ") — блокировка по адресу, обход DPI не поможет", ") — address block, DPI bypass will not help",
        ),
        // #2155
        arrayOf(
            "не подключается: ", "does not connect: ", "", "",
        ),
        // #649
        arrayOf(
            "не подтверждён (", "not confirmed (", ")", ")",
        ),
        // #1162
        arrayOf(
            "не получилось: ", "did not work: ", "", "", "", "",
        ),
        // #1757
        arrayOf(
            "не разрешился ", "did not resolve ", "", "",
        ),
        // #807
        arrayOf(
            "не соединилась за ", "did not connect in ", " с", " s",
        ),
        // #1284
        arrayOf(
            "не удалось поднять туннель: не заработала ни одна из ", "could not raise the tunnel: none of the ", " точек", " points worked",
        ),
        // #863
        arrayOf(
            "не удалось подписаться на состояние туннеля: ", "could not subscribe to the tunnel state: ", "", "",
        ),
        // #259
        arrayOf(
            "не удалось открыть раздел ", "could not open section ", ": ", ": ",
        ),
        // #1408
        arrayOf(
            "не-base64 символ '", "non-base64 character '", "'", "'",
        ),
        // #2115
        arrayOf(
            "неверный логин или пароль (", "wrong login or password (", ")", ")",
        ),
        // #1605
        arrayOf(
            "неизвестный escape \\", "unknown escape \\", "", "",
        ),
        // #1554
        arrayOf(
            "неизвестный ключ «-", "unknown option \"-", "»", "\"",
        ),
        // #134
        arrayOf(
            "неизвестный приём «", "unknown trick \"", "»", "\"",
        ),
        // #1551
        arrayOf(
            "неизвестный ключ «", "unknown option \"", "»", "\"",
        ),
        // #1622
        arrayOf(
            "нет ни свежего ключа (", "no fresh key (", "), ни кеша, ни ручного", "), no cache, no manual one",
        ),
        // #1802
        arrayOf(
            "нет ответа от ", "no answer from ", " за ", " for ", " с", " s",
        ),
        // #1498
        arrayOf(
            "нет ответа на подключение (", "no answer to the connection (", " с)", " s)",
        ),
        // #1972
        arrayOf(
            "нет ответа за ", "no answer in ", " с", " s",
        ),
        // #1763
        arrayOf(
            "нет ответа ", "no answer ", "мс", "ms",
        ),
        // #1069
        arrayOf(
            "нет приложений с выходом «Само», для которых есть замер (", "no apps with exit \"Auto\" for which a measurement exists (", ")", ")",
        ),
        // #1268
        arrayOf(
            "нет связи с WARP — повторю через ", "no connection to WARP — retrying in ", "", "",
        ),
        // #1621
        arrayOf(
            "ни одно зеркало не ответило: ", "no mirror answered: ", "", "",
        ),
        // #1252
        arrayOf(
            "новая сеть: ", "new network: ", "", "",
        ),
        // #159
        arrayOf(
            "новый конфиг: endpoint ", "new config: endpoint ", " (прежний: ", " (previous: ", ")", ")",
        ),
        // #1249
        arrayOf(
            "новый tun за ", "new tun did not open in ", " с не открылся — прежний закрыт, VPN снят до подъёма", " s — the old one closed, VPN down until the raise",
        ),
        // #1121
        arrayOf(
            "ночная диагностика Wi-Fi: сеть «", "night Wi-Fi diagnostics: network \"", "», экран выключен, WARP-точка ", "\", screen off, WARP point ", "; ", "; ",
        ),
        // #1138
        arrayOf(
            "ночная диагностика Wi-Fi не удалась: ", "night Wi-Fi diagnostics failed: ", " ", " ", "", "",
        ),
        // #1127
        arrayOf(
            "ночная диагностика пути: ", "night path diagnostics: ", "; ", "; ", "", "",
        ),
        // #814
        arrayOf(
            "обновления: ", "updates: ", " в «Загрузках» — скачал сам (", " in \"Downloads\" — downloaded it myself (", ", ", ", ", " байт, ", " bytes, ", "); ставится нажатием на файл", "); installed by tapping the file",
        ),
        // #804
        arrayOf(
            "обновления: системная загрузка ", "updates: the system download ", " — ", " — ", ", статус ", ", status ", ", причина ", ", reason ", "; убираю её и качаю сам", "; removing it and downloading myself",
        ),
        // #808
        arrayOf(
            "обновления: качаю ", "updates: downloading ", " сам — системная загрузка ", " myself — the system download ", "", "",
        ),
        // #815
        arrayOf(
            "обновления: сам (", "updates: self download (", ") не скачал — ", ") failed — ", "", "",
        ),
        // #1150
        arrayOf(
            "обновления WilyScout: сети GitHub в маршрутах туннеля (+", "WilyScout updates: GitHub networks in the tunnel routes (+", ") — обновление и списки сайтов качаются через туннель", ") — the update and site lists download through the tunnel",
        ),
        // #583
        arrayOf(
            "обновления: убрал системные загрузки прошлых версий, которые так и не скачались: ", "updates: removed system downloads of past versions that never finished: ", "", "",
        ),
        // #798
        arrayOf(
            "обновления: ", "updates: ", " уже в системной загрузке — слежу; встанет — скачаю сам", " is already in the system download — watching; if it stalls I will download it myself",
        ),
        // #795
        arrayOf(
            "обновления: убрал вставшие системные загрузки прошлых попыток: ", "updates: removed stuck system downloads of previous attempts: ", "", "",
        ),
        // #582
        arrayOf(
            "обновления: ", "updates: ", " уже в «Загрузках» — ставится нажатием на файл", " is already in \"Downloads\" — install by tapping the file",
        ),
        // #801
        arrayOf(
            "обновления: ", "updates: ", " в «Загрузках» — ставится нажатием на файл", " in \"Downloads\" — installed by tapping the file",
        ),
        // #797
        arrayOf(
            "обновления: скачиваю ", "updates: downloading ", " в «Загрузки» системной загрузкой", " to \"Downloads\" with the system download",
        ),
        // #796
        arrayOf(
            "обновления: системная загрузка не приняла файл — ", "updates: the system download did not accept the file — ", "", "",
        ),
        // #1651
        arrayOf(
            "обновлён ", "updated ", " дн назад — стоит обновить", " days ago — worth refreshing",
        ),
        // #579
        arrayOf(
            "обновления: проверка не прошла — ", "updates: check failed — ", "", "",
        ),
        // #1650
        arrayOf(
            "обновлён ", "updated ", " ч назад", " h ago",
        ),
        // #1522
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — открылся напрямую с приёмом ", " — opened directly with trick ", " (", " (", ", ", ", ", ")", ")",
        ),
        // #1528
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — ", " — ", " напрямую не открылся (", " did not open directly (", ") — это соединение через туннель, ", ") — this connection goes through the tunnel, ",
        ),
        // #1518
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — ", " — ", ": ни напрямую, ни через туннель не подключился (", ": connected neither directly nor through the tunnel (", ")", ")",
        ),
        // #1526
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — напрямую не открывается (", " — does not open directly (", "); ", "); ", " мин ", " min ",
        ),
        // #906
        arrayOf(
            "обход DPI: напрямую ", "DPI bypass: direct ", ", через туннель ", ", via tunnel ", ", сейчас ", ", now ", "", "",
        ),
        // #1186
        arrayOf(
            "обход DPI: сеть «", "DPI bypass: network \"", "» — ", "\" — ", ": напрямую через провайдера, мимо WARP; приложения: ", ": directly via the provider, past WARP; apps: ",
        ),
        // #1185
        arrayOf(
            "обход DPI: на сети «", "DPI bypass: network \"", "» план есть (", "\" has a plan (", "), но приложений для него в туннеле нет", "), but no apps for it in the tunnel",
        ),
        // #1531
        arrayOf(
            "обход DPI за сессию: соединений ", "DPI bypass this session: connections ", " — напрямую ", " — direct ", "", "",
        ),
        // #1192
        arrayOf(
            "обход DPI: для сети «", "DPI bypass: a plan appeared for network \"", "» появился план (", "\" (", ") — ", ") — ",
        ),
        // #958
        arrayOf(
            "обход DPI: не включился (", "DPI bypass: did not turn on (", ": ", ": ", ")", ")",
        ),
        // #1521
        arrayOf(
            "обход DPI: у этой сети нет IPv6 напрямую (", "DPI bypass: this network has no direct IPv6 (", ") — соединения по IPv6 дальше не разбираю, они идут через туннель, как раньше", ") — not dispatching IPv6 connections further, they go through the tunnel, as before",
        ),
        // #1181
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — мимо туннеля (не отмечены в «Приложениях»), обход их не видит", " — past the tunnel (not ticked in \"Apps\"), bypass does not see them",
        ),
        // #1516
        arrayOf(
            "обход DPI: разбираю уже ", "DPI bypass: already handling ", " соединений — новые идут через туннель, как раньше", " connections — new ones go through the tunnel, as before",
        ),
        // #1183
        arrayOf(
            "обход DPI: ", "DPI bypass: ", " — «Второй выход», не трогаю", " — \"Second exit\", not touching",
        ),
        // #1191
        arrayOf(
            "обход DPI: план обновлён на лету — ", "DPI bypass: plan updated on the fly — ", "", "",
        ),
        // #1176
        arrayOf(
            "обход DPI: для сети «", "DPI bypass: no plan for network \"", "» плана нет (", "\" (",
        ),
        // #1598
        arrayOf(
            "ожидался '", "expected '", "'", "'",
        ),
        // #1600
        arrayOf(
            "ожидалось ", "expected ", "", "",
        ),
        // #1783
        arrayOf(
            "ответ ", "answer ", " не похож на Cloudflare", " does not look like Cloudflare",
        ),
        // #1803
        arrayOf(
            "ответ оборвался: ", "answer cut off: ", "", "",
        ),
        // #731
        arrayOf(
            "ответ больше ", "answer over ", " МБ", " MB",
        ),
        // #732
        arrayOf(
            "ответ больше ", "answer over ", " КБ", " KB",
        ),
        // #1764
        arrayOf(
            "ответ ", "answer ", "", "",
        ),
        // #2046
        arrayOf(
            "ответа нет: ", "no answer: ", "", "",
        ),
        // #1741
        arrayOf(
            "открылся, ", "opened, ", " мс", " ms",
        ),
        // #1446
        arrayOf(
            "открыт, но медленно (", "open, but slow (", "); с приёмом «", "); with the \"", "» — ", "\" trick — ", ": замедляют по имени сайта", ": throttled by site name",
        ),
        // #285
        arrayOf(
            "отмечены ", "ticked ", "", "",
        ),
        // #2032
        arrayOf(
            "отправка не удалась: ", "send failed: ", ": ", ": ", "", "",
        ),
        // #2060
        arrayOf(
            "отправка: ", "send: ", ": ", ": ", "", "",
        ),
        // #75
        arrayOf(
            "ошибка в фоновом потоке «", "error in background thread \"", "» — поток остановлен, приложение работает", "\" — thread stopped, the app keeps working",
        ),
        // #1611
        arrayOf(
            "пакет «как Chrome» — ", "\"like Chrome\" packet — ", " байт вместо ", " bytes instead of ", "", "",
        ),
        // #342
        arrayOf(
            "параметры мусора AWG: ", "AWG junk parameters: ", "", "",
        ),
        // #59
        arrayOf(
            "параметры мусора: ", "junk parameters: ", "", "",
        ),
        // #2101
        arrayOf(
            "пароль аккаунта записан у Proton по старой схеме (версия ", "the account password is stored at Proton under the old scheme (version ", ") — войдите один раз на account.proton.me и повторите", ") — sign in once at account.proton.me and retry",
        ),
        // #1869
        arrayOf(
            "первичный UDP-скан с маской ", "primary UDP scan with mask ", " (чистый WireGuard на этой сети не работает)…", " (clean WireGuard does not work on this network)…",
        ),
        // #1870
        arrayOf(
            "первичный UDP-скан (", "primary UDP scan (", ")", ")",
        ),
        // #429
        arrayOf(
            "перебор ", "walkthrough ", ": ", ": ",
        ),
        // #416
        arrayOf(
            "переключение из топа: ", "switch from the top: ", " · шум ", " · noise ", "", "",
        ),
        // #417
        arrayOf(
            "переключение не начато: ", "switch not started: ", "", "",
        ),
        // #1282
        arrayOf(
            "переключаюсь на ", "switching to ", "", "",
        ),
        // #1966
        arrayOf(
            "перенаправление на ", "redirect to ", "", "",
        ),
        // #1276
        arrayOf(
            "переподъём не удался (попытка ", "re-raise failed (attempt ", " из 3) — повторю через 8 с", " of 3) — retrying in 8 s",
        ),
        // #1269
        arrayOf(
            "переподключение прекращено: ", "reconnecting stopped: ", " медленных попыток подряд", " slow attempts in a row",
        ),
        // #1278
        arrayOf(
            "переход на ", "switching to ", "", "",
        ),
        // #1606
        arrayOf(
            "плохое число '", "bad number '", "'", "'",
        ),
        // #1289
        arrayOf(
            "повторю сам через ", "retrying myself in ", " (попытка ", " (attempt ", " из ", " of ", "); ", "); ",
        ),
        // #2039
        arrayOf(
            "повтор инициации №", "initiation retry #", " — ответа не было ", " — no answer for ", " мс", " ms",
        ),
        // #1298
        arrayOf(
            "подбор сервиса: на рукопожатие (", "service scan: the handshake (", ") ответили ", ") was answered by ", " из ", " of ", " точек", " points",
        ),
        // #1300
        arrayOf(
            "подбор сервиса: на мусоре ", "service scan: on junk ", "/", "/", "/", "/", " никто не ответил — ", " nobody answered — ",
        ),
        // #1302
        arrayOf(
            "подбор сервиса: ", "service scan: ", " · ", " · ", " — ", " — ", ", не беру", ", not taking",
        ),
        // #1294
        arrayOf(
            "подбор сервиса не удался: ", "service scan failed: ", " ", " ", "", "",
        ),
        // #1295
        arrayOf(
            "подбор сервиса: экран погашен — не даю телефону уснуть, пока ищу (не дольше ", "service scan: screen off — keeping the phone awake while searching (no longer than ", " мин)", " min)",
        ),
        // #330
        arrayOf(
            "подбор не запущен: работает другой VPN (", "scan not started: another VPN is running (", ") — попросил его выключить", ") — asked to turn it off",
        ),
        // #1296
        arrayOf(
            "подбор сервиса: удержать телефон от сна не вышло (", "service scan: could not keep the phone from sleep (", ") — ищу как есть", ") — searching as is",
        ),
        // #331
        arrayOf(
            "подбор запущен принудительно несмотря на интерфейс ", "scan force-started despite interface ", "", "",
        ),
        // #183
        arrayOf(
            "подбор не оставил туннель — возвращаю прежний: ", "the scan left no tunnel — restoring the previous one: ", "", "",
        ),
        // #1304
        arrayOf(
            "подбор сервиса: точек с данными — ", "service scan: points with data — ", ", ", ", ",
        ),
        // #328
        arrayOf(
            "подбор: старт (", "scan: start (", "", "",
        ),
        // #1313
        arrayOf(
            "подбор нашёл ", "scan found ", "", "",
        ),
        // #770
        arrayOf(
            "подбор: ", "scan: ", "", "",
        ),
        // #971
        arrayOf(
            "подозрение: ", "suspicion: ", "", "",
        ),
        // #540
        arrayOf(
            "подсетей: ", "subnets: ", "", "",
        ),
        // #1646
        arrayOf(
            "подсети: ", "subnets: ", "", "",
        ),
        // #939
        arrayOf(
            "подъём: экземпляр ", "raise: instance ", ", эпоха ", ", epoch ", "", "",
        ),
        // #935
        arrayOf(
            "подъём сорвался: ", "raise failed: ", ": ", ": ", "", "",
        ),
        // #1580
        arrayOf(
            "позиция «", "position \"", "» у --", "\" at --", " не разобрана — примеры: 1, 1+s, 3+s, -1, 0+sm, 1:3:5", " not parsed — examples: 1, 1+s, 3+s, -1, 0+sm, 1:3:5",
        ),
        // #1560
        arrayOf(
            "позиция «", "position \"", "» для --tlsrec больше 65535", "\" for --tlsrec over 65535",
        ),
        // #1327
        arrayOf(
            "поиск выхода за рубежом не удался: ", "foreign-exit search failed: ", " ", " ", "", "",
        ),
        // #1324
        arrayOf(
            "поиск выхода за рубежом: выход WARP через ", "foreign-exit search: WARP exit via ", ", телефон на зарядке, экран выключен ", ", phone charging, screen off ",
        ),
        // #1322
        arrayOf(
            "поиск выхода за рубежом отложен: трафик шёл ", "foreign-exit search postponed: traffic flowed ", " с назад ", " s ago ",
        ),
        // #1334
        arrayOf(
            "поиск выхода за рубежом: нашлось ", "foreign-exit search: found ", " — ", " — ",
        ),
        // #1653
        arrayOf(
            "порт вне диапазона: ", "port out of range: ", "", "",
        ),
        // #729
        arrayOf(
            "посредник Proton: ключ сертификата ", "Proton middleman: certificate key ", " не из закреплённых", " not among the pinned",
        ),
        // #921
        arrayOf(
            "потоки: ", "streams: ", "", "",
        ),
        // #1243
        arrayOf(
            "приложения: ", "apps: ", " работает внутри приложения ", " runs inside the app ", ", а его нет на телефоне (или оно выключено) — ", ", which is not on the phone (or is off) — ", " может не открыться", " may not open",
        ),
        // #1240
        arrayOf(
            "приложения: со своим выходом — ещё ", "apps: with their own exit — ", " (", " more (", ")", ")",
        ),
        // #1239
        arrayOf(
            "приложения: не удалось добавить ", "apps: could not add ", " в VPN — приложение недоступно в этом профиле или системе", " to the VPN — the app is unavailable in this profile or system",
        ),
        // #1035
        arrayOf(
            "приложения отправили ", "apps sent ", " байт, ответов им пока нет — жду проверку связи", " bytes, no answers for them yet — waiting for the connectivity check",
        ),
        // #1241
        arrayOf(
            "приложения: только выбранные (", "apps: selected only (", ") и сам WilyScout — для проверок", ") and WilyScout itself — for checks",
        ),
        // #1246
        arrayOf(
            "приложения: все, кроме выбранных (", "apps: all except selected (", ")", ")",
        ),
        // #1645
        arrayOf(
            "примеры: ", "examples: ", "", "",
        ),
        // #241
        arrayOf(
            "приоритет подбора: ", "scan priority: ", "", "",
        ),
        // #1523
        arrayOf(
            "приём не работает на этом телефоне: ", "the trick does not work on this phone: ", "", "",
        ),
        // #1345
        arrayOf(
            "пробую ", "trying ", " (", " (", ")", ")",
        ),
        // #758
        arrayOf(
            "проверено ", "checked ", " из ", " of ", ", работают ", ", working ", "", "",
        ),
        // #1146
        arrayOf(
            "проверка связи (", "connectivity check (", "): ", "): ", "; ", "; ", "", "",
        ),
        // #1049
        arrayOf(
            "проверка связи не удалась: ", "connectivity check failed: ", " ", " ", "", "",
        ),
        // #1169
        arrayOf(
            "проверка связи: через туннель нет ответа — переход на ", "connectivity check: no answer through the tunnel — switching to ", "", "",
        ),
        // #1088
        arrayOf(
            "проверка Telegram через ", "Telegram check via ", " (для сравнения): ", " (for comparison): ",
        ),
        // #1205
        arrayOf(
            "проверка точки перед переключением: ", "checking the point before switching: ", " ", " ",
        ),
        // #1903
        arrayOf(
            "проверка на заморозку · ", "freeze check · ", "", "",
        ),
        // #1895
        arrayOf(
            "проверка сайтов · ", "site check · ", "", "",
        ),
        // #1336
        arrayOf(
            "промолчавшие в этом цикле — в конец перебора: ", "silent in this cycle — to the end of the iteration: ", "", "",
        ),
        // #58
        arrayOf(
            "профиль шума выбран вручную: ", "noise profile chosen manually: ", "", "",
        ),
        // #1915
        arrayOf(
            "профиль шума: ", "noise profile: ", "", "",
        ),
        // #5
        arrayOf(
            "прочего ", "other ", "", "",
        ),
        // #1411
        arrayOf(
            "публичный ключ X25519: нужно 32 байта, а пришло ", "X25519 public key: 32 bytes needed, got ", "", "",
        ),
        // #1866
        arrayOf(
            "пул: обычные AWG/WireGuard UDP-подсети ", "pool: regular AWG/WireGuard UDP subnets ", "", "",
        ),
        // #1584
        arrayOf(
            "разрез ", "cut ", " вне тела записи 6..", " outside the record body 6..", "", "",
        ),
        // #203
        arrayOf(
            "расписание фонового подбора не настроено: ", "background scan schedule not configured: ", "", "",
        ),
        // #449
        arrayOf(
            "регион выхода не определён: запрос ушёл мимо WARP (", "exit region undetermined: the request went past WARP (", ")", ")",
        ),
        // #448
        arrayOf(
            "регион выхода через WARP: ", "exit region via WARP: ", "", "",
        ),
        // #1480
        arrayOf(
            "редиректор назвал кластер «", "the redirector named the cluster \"", "», имя узла из него не составить", "\", a node name cannot be built from it",
        ),
        // #1485
        arrayOf(
            "редиректор не открылся (", "the redirector did not open (", ")", ")",
        ),
        // #1483
        arrayOf(
            "редиректор: ", "redirector: ", "", "",
        ),
        // #1449
        arrayOf(
            "режет DPI (", "DPI cuts it (", ") — открывается с приёмами: ", ") — opens with tricks: ", "", "",
        ),
        // #1452
        arrayOf(
            "режет DPI (", "DPI cuts it (", "); эти приёмы не помогают", "); these tricks do not help",
        ),
        // #167
        arrayOf(
            "резервная точка по умолчанию для ", "default backup endpoint for ", ": ", ": ", " (вторая лучшая проверенная)", " (second best verified)",
        ),
        // #1346
        arrayOf(
            "резервная точка ", "backup ", ", выбранная вручную: ", " point, manually chosen: ", " — она в переборе вторая", " — it is second in the iteration",
        ),
        // #415
        arrayOf(
            "резервная точка для сети «", "backup endpoint for network \"", "» выбрана: ", "\" chosen: ", " (туннель не трогаю)", " (not touching the tunnel)",
        ),
        // #1307
        arrayOf(
            "резервная точка по умолчанию для ", "default backup point for ", ": ", ": ", "", "",
        ),
        // #469
        arrayOf(
            "резервная точка для сети «", "backup endpoint for network \"", "» снята", "\" removed",
        ),
        // #1132
        arrayOf(
            "роутерный Cloudflare trace: warp=", "router Cloudflare trace: warp=", "", "",
        ),
        // #2057
        arrayOf(
            "рукопожатий ", "handshakes ", ", вверх ", ", up ", " КБ, вниз ", " KB, down ", " КБ, ", " KB, ",
        ),
        // #760
        arrayOf(
            "рукопожатие без ответа Telegram — ", "handshake without a Telegram answer — ", ", ", ", ",
        ),
        // #1744
        arrayOf(
            "сайт видит страну ", "the site sees country ", " — её сервис не обслуживает", " — the service does not serve it",
        ),
        // #741
        arrayOf(
            "сайтов ", "sites ", " → адресов ", " → addresses ", ", не найдено ", ", not found ", ", не скачано: ", ", not downloaded: ", "", "",
        ),
        // #741
        arrayOf(
            "сайтов ", "sites ", " → адресов ", " → addresses ", ", не скачано: ", ", not downloaded: ", "", "",
        ),
        // #741
        arrayOf(
            "сайтов ", "sites ", " → адресов ", " → addresses ", ", не найдено ", ", not found ", "", "",
        ),
        // #741
        arrayOf(
            "сайтов ", "sites ", " → адресов ", " → addresses ", "", "",
        ),
        // #232
        arrayOf(
            "сбой обработчика (", "handler failure (", "): ", "): ", "", "",
        ),
        // #937
        arrayOf(
            "сбой подъёма без падения · поток ", "raise failure without a crash · thread ", "\n", "\n", "", "",
        ),
        // #1027
        arrayOf(
            "сброс прежних соединений не удался: ", "resetting previous connections failed: ", "", "",
        ),
        // #144
        arrayOf(
            "своей (", "own (", ")", ")",
        ),
        // #488
        arrayOf(
            "свой профиль добавлен в список резервных: ", "own profile added to the backup list: ", "", "",
        ),
        // #1438
        arrayOf(
            "своя (", "own (", ")", ")",
        ),
        // #132
        arrayOf(
            "своя · ", "own · ", "", "",
        ),
        // #851
        arrayOf(
            "связь оборвалась: ", "connection broke: ", " байт из ", " bytes of ", "", "",
        ),
        // #363
        arrayOf(
            "связь: интернет ", "link: internet ", ", ", ", ",
        ),
        // #2043
        arrayOf(
            "сервер молчит: ", "server silent: ", " ", " ", " за ", " for ", " мс без ответа", " ms without an answer",
        ),
        // #2076
        arrayOf(
            "сервер принял рукопожатие, но данных не пропускает: ", "the server accepted the handshake but does not pass data: ", " пакетов отправлено, ответа нет ", " packets sent, no answer for ", " с", " s",
        ),
        // #2043
        arrayOf(
            "сервер молчит: ", "server silent: ", " инициаций за ", " initiations for ", " мс без ответа", " ms without an answer",
        ),
        // #2043
        arrayOf(
            "сервер молчит: ", "server silent: ", " инициация за ", " initiation for ", " мс без ответа", " ms without an answer",
        ),
        // #942
        arrayOf(
            "сервер ", "server ", ", шум ", ", noise ", ", ", ", ",
        ),
        // #57
        arrayOf(
            "сервер выбран вручную: ", "server chosen manually: ", "", "",
        ),
        // #1756
        arrayOf(
            "сервер ответил кодом ", "the server answered with code ", "", "",
        ),
        // #838
        arrayOf(
            "сервер ответил HTTP ", "server answered HTTP ", "", "",
        ),
        // #1936
        arrayOf(
            "сервер вернул HTTP ", "the server returned HTTP ", "", "",
        ),
        // #62
        arrayOf(
            "сервер вручную ", "manual server ", "", "",
        ),
        // #1370
        arrayOf(
            "сервис не запустился: ", "the service did not start: ", " ", " ", "", "",
        ),
        // #314
        arrayOf(
            "сервис WilyScout не вернул результат lane ", "the WilyScout service returned no result for lane ", " за 90 секунд", " within 90 seconds",
        ),
        // #901
        arrayOf(
            "сервис запущен, процесс ", "service started, process ", ", сборка ", ", build ",
        ),
        // #2129
        arrayOf(
            "сервис ответил не JSON (HTTP ", "the service answered non-JSON (HTTP ", ")", ")",
        ),
        // #1369
        arrayOf(
            "сервис не запустился: ", "the service did not start: ", "", "",
        ),
        // #2131
        arrayOf(
            "сервис: ", "service: ", "", "",
        ),
        // #1119
        arrayOf(
            "сертификат не для ", "certificate not for ", "", "",
        ),
        // #2077
        arrayOf(
            "сессия молчит: ", "session silent: ", " пакетов отправлено, ответа нет ", " packets sent, no answer for ", " с", " s",
        ),
        // #2049
        arrayOf(
            "сессия старше ", "session older than ", " с — сервер её уже мог выбросить, пересогласовываю", " s — the server may have dropped it, renegotiating",
        ),
        // #2055
        arrayOf(
            "сессия не пересогласовывается: ", "session not renegotiating: ", "", "",
        ),
        // #273
        arrayOf(
            "сети выбранных приложений (", "networks of selected apps (", "): ", "): ", " маршрутов", " routes",
        ),
        // #271
        arrayOf(
            "сети выбранных приложений не собраны: не скачались списки ", "networks of selected apps not built: lists did not download: ", " (две попытки подряд — маршруты пока «весь трафик»)", " (two attempts in a row — routes stay \"all traffic\" for now)",
        ),
        // #2054
        arrayOf(
            "сеть медленная, туннель не рву: пробую ещё, пока сессии нет ", "the network is slow, not tearing the tunnel down: retrying while the session is under ", " с", " s",
        ),
        // #1254
        arrayOf(
            "сеть пропала (", "network gone (", "): старый UDP-сокет мёртв", "): the old UDP socket is dead",
        ),
        // #1255
        arrayOf(
            "сеть пропала (", "network gone (", "), есть другая", "), another exists",
        ),
        // #1251
        arrayOf(
            "сеть появилась: ", "network appeared: ", "", "",
        ),
        // #948
        arrayOf(
            "сеть туннеля: ", "tunnel network: ", "", "",
        ),
        // #928
        arrayOf(
            "система перезапустила сервис — поднимаю последнюю рабочую конфигурацию (", "the system restarted the service — raising the last working configuration (", ")", ")",
        ),
        // #852
        arrayOf(
            "скачано ", "downloaded ", " байт из ", " bytes of ", "", "",
        ),
        // #802
        arrayOf(
            "скачано ", "downloaded ", " байт", " bytes",
        ),
        // #754
        arrayOf(
            "скачиваю список «", "downloading list \"", "»", "\"",
        ),
        // #374
        arrayOf(
            "скорость через туннель: ", "speed through the tunnel: ", "", "",
        ),
        // #1569
        arrayOf(
            "слишком много групп --auto (больше ", "too many --auto groups (more than ", ")", ")",
        ),
        // #1561
        arrayOf(
            "слишком много --tlsrec (больше ", "too many --tlsrec (more than ", ")", ")",
        ),
        // #1558
        arrayOf(
            "слишком много кусков (больше ", "too many parts (more than ", ")", ")",
        ),
        // #913
        arrayOf(
            "смен сети ", "network changes ", ", перестроек ", ", rebuilds ", "", "",
        ),
        // #1424
        arrayOf(
            "смешанный случай: ", "mixed case: ", " ресурсов чинит ByeDPI, ", " resources are fixed by ByeDPI, ", " — только WARP; нужны оба слоя", " — only WARP; both layers are needed",
        ),
        // #867
        arrayOf(
            "снимок состояния не записан: ", "state snapshot not written: ", "", "",
        ),
        // #396
        arrayOf(
            "снял ручной сервер ", "dropped the manual server ", ": в тройке лучших его нет", ": it is not in the top three",
        ),
        // #1028
        arrayOf(
            "соединение ", "connection ", "(", "(", ") молчит после переподключения ", ") silent for ", " с, а туннель работает — сбросил, приложение откроет новое; дальше такие сбросы не пишу по одному", " s after reconnect while the tunnel works — reset it, the app will open a new one; further such resets are not logged one by one",
        ),
        // #1028
        arrayOf(
            "соединение ", "connection ", "(", "(", ") молчит после переподключения ", ") silent for ", " с, а туннель работает — сбросил, приложение откроет новое", " s after reconnect while the tunnel works — reset it, the app will open a new one",
        ),
        // #1800
        arrayOf(
            "соединение с ", "connection to ", ": ", ": ", " ", " ", "", "",
        ),
        // #1786
        arrayOf(
            "соединение оборвалось на ", "the connection broke at ", " КБ из ", " KB of ", "", "",
        ),
        // #1965
        arrayOf(
            "соединение с ", "connection to ", ": ", ": ", "", "",
        ),
        // #968
        arrayOf(
            "сокет закрылся во время подъёма (", "the socket closed during the raise (", ": ", ": ", ")", ")",
        ),
        // #2033
        arrayOf(
            "сокет не отправляет пакеты (", "the socket is not sending packets (", ") — похоже, сменилась сеть", ") — the network seems to have changed",
        ),
        // #944
        arrayOf(
            "сокет: ", "socket: ", " ", " ", "", "",
        ),
        // #1759
        arrayOf(
            "сокет: ", "socket: ", "", "",
        ),
        // #2133
        arrayOf(
            "соль SRP короче 10 байт (", "SRP salt shorter than 10 bytes (", ")", ")",
        ),
        // #1860
        arrayOf(
            "сохранённая точка работает, но рабочих точек ", "the saved endpoint works, but working endpoints: ", " — мало для очереди, полный подбор", " — too few for a queue, full scan",
        ),
        // #1858
        arrayOf(
            "сохранённые точки работают, но выходят через ", "saved endpoints work but exit via ", " — ", " — ",
        ),
        // #771
        arrayOf(
            "списки: авто-обновление затронуло ", "lists: auto-update touched ", " из ", " of ", "", "",
        ),
        // #68
        arrayOf(
            "списки: ", "lists: ", " не скачался — остаётся старый кеш", " did not download — the old cache stays",
        ),
        // #757
        arrayOf(
            "списки не скачались (", "the lists did not download (", ")", ")",
        ),
        // #67
        arrayOf(
            "списки: тяну ", "lists: pulling ", " …", " …",
        ),
        // #558
        arrayOf(
            "списков ", "lists ", ", напрямую ", ", direct ", "", "",
        ),
        // #156
        arrayOf(
            "список доступности не записан: ", "availability list not written: ", "", "",
        ),
        // #1202
        arrayOf(
            "сравнение: проба Cloudflare закреплена за ", "comparison: the Cloudflare probe is pinned to ", " — ", " — ", "", "",
        ),
        // #311
        arrayOf(
            "сравнение маршрутов: итог выгружен — ", "route comparison: result exported — ", "", "",
        ),
        // #1596
        arrayOf(
            "срочный байт не отправляется: ", "urgent byte not sent: ", "", "",
        ),
        // #979
        arrayOf(
            "старая сессия освободилась (эпоха ", "the old session was released (epoch ", ") — не трогаю текущую", ") — not touching the current one",
        ),
        // #2130
        arrayOf(
            "сторонний сервис: ", "third-party service: ", " — ", " — ", "", "",
        ),
        // #2128
        arrayOf(
            "сторонний сервис не отвечает (", "the third-party service does not answer (", ")", ")",
        ),
        // #1969
        arrayOf(
            "страна ", "country ", " — сервис отказывает", " — the service refuses",
        ),
        // #1970
        arrayOf(
            "страна ", "country ", "", "",
        ),
        // #1549
        arrayOf(
            "строка длиннее ", "the line is longer than ", " символов — вставлено что-то не то", " characters — something else was pasted",
        ),
        // #352
        arrayOf(
            "телефон: ", "phone: ", " ", " ", ", Android ", ", Android ", " ", " ",
        ),
        // #1317
        arrayOf(
            "тихий подбор не удался: ", "quiet scan failed: ", " ", " ", "", "",
        ),
        // #1314
        arrayOf(
            "тихий подбор: у Wi-Fi нет своих точек, экран выключен ", "quiet scan: Wi-Fi has no points of its own, screen off ", " мин — подбираю для этой Wi-Fi ", " min — picking for this Wi-Fi ",
        ),
        // #1525
        arrayOf(
            "тишина после приветствия — приём ", "silence after the greeting — trick ", " не помог", " did not help",
        ),
        // #1499
        arrayOf(
            "тишина после приветствия TLS (", "silence after the TLS greeting (", " с)", " s)",
        ),
        // #761
        arrayOf(
            "только порт — ", "port only — ", ", не подключились — ", ", did not connect — ", "", "",
        ),
        // #560
        arrayOf(
            "только выбранные приложения (", "only selected apps (", ")", ")",
        ),
        // #543
        arrayOf(
            "только выбранные (", "only selected (", ")", ")",
        ),
        // #430
        arrayOf(
            "точка ", "endpoint ", "/", "/", ": ", ": ", ", шум ", ", noise ", "", "",
        ),
        // #932
        arrayOf(
            "точка сменилась: ", "point changed: ", " → ", " → ", " (так решило приложение)", " (decided by the app)",
        ),
        // #1032
        arrayOf(
            "трафик пошёл: вверх ", "traffic flowing: up ", ", вниз ", ", down ", " байт", " bytes",
        ),
        // #2058
        arrayOf(
            "трафика нет ", "no traffic for ", " с, ", " s, ",
        ),
        // #983
        arrayOf(
            "туннель закрыт: прошло ", "tunnel closed: ", " байт вверх, ", " bytes up, ", " вниз", " down",
        ),
        // #557
        arrayOf(
            "туннелирование: записано — приложений ", "tunneling: saved — apps ", ", ", ", ",
        ),
        // #162
        arrayOf(
            "туннель поднят на подобранном конфиге: ", "tunnel up on the found config: ", "", "",
        ),
        // #184
        arrayOf(
            "туннель снова поднят после подбора: ", "tunnel up again after the scan: ", "", "",
        ),
        // #185
        arrayOf(
            "туннель не вернулся после подбора: ", "the tunnel did not return after the scan: ", "", "",
        ),
        // #186
        arrayOf(
            "туннель не вернулся: ", "the tunnel did not return: ", "", "",
        ),
        // #163
        arrayOf(
            "туннель не поднялся: ", "tunnel did not come up: ", "", "",
        ),
        // #1275
        arrayOf(
            "туннель переподнят: ", "tunnel re-raised: ", "", "",
        ),
        // #870
        arrayOf(
            "туннель работает: ", "tunnel works: ", "", "",
        ),
        // #2034
        arrayOf(
            "туннель закрыт (", "tunnel closed (", ")", ")",
        ),
        // #1021
        arrayOf(
            "туннель поднят: ", "tunnel up: ", "", "",
        ),
        // #1236
        arrayOf(
            "устаревшая попытка: ", "stale attempt: ", " — текущую не трогаю", " — not touching the current one",
        ),
        // #4
        arrayOf(
            "файлов ", "files ", "", "",
        ),
        // #1952
        arrayOf(
            "фактический WG/UDP-скан: валидный handshake/cookie ответил на ", "actual WG/UDP scan: valid handshake/cookie answered on ", " из ", " of ", " endpoints; ", " endpoints; ",
        ),
        // #1956
        arrayOf(
            "фактический WG/UDP-скан: handshake/cookie ответов ", "actual WG/UDP scan: handshake/cookie answers ", " из ", " of ", "; ", "; ",
        ),
        // #1954
        arrayOf(
            "фактический WG/UDP-скан: ни один из ", "actual WG/UDP scan: none of the ", " endpoints не ответил на корректный handshake; ", " endpoints answered a correct handshake; ",
        ),
        // #128
        arrayOf(
            "фейк: sendfile не сработал (", "fake: sendfile did not work (", ")", ")",
        ),
        // #124
        arrayOf(
            "фейк: нет места для файла (", "fake: no room for the file (", ")", ")",
        ),
        // #767
        arrayOf(
            "фоновый подбор отложен: работает другой VPN (", "background scan postponed: another VPN is running (", ") — сам его не выключаю; повторю позже", ") — not turning it off myself; will retry later",
        ),
        // #1423
        arrayOf(
            "через ByeDPI всё равно лежат: ", "still down through ByeDPI: ", " из ", " of ", " → это блокировка по IP/маршруту, нужен подобранный endpoint WARP", " → this is an IP/route block, a picked WARP endpoint is needed",
        ),
        // #1093
        arrayOf(
            "через ", "via ", " ", " ", " — второй выход не лучше, оставляю штатный маршрут", " — the second exit is not better, keeping the regular route",
        ),
        // #1092
        arrayOf(
            "через ", "via ", " ", " ", " — второй выход пока не подтвердил работу", " — the second exit has not confirmed work yet",
        ),
        // #2008
        arrayOf(
            "через WARP по правилу ", "via WARP by rule ", "", "",
        ),
        // #2135
        arrayOf(
            "число длиннее ", "number longer than ", " байт", " bytes",
        ),
        // #1872
        arrayOf(
            "чистый WireGuard молчит (", "clean WireGuard is silent (", " из ", " of ", ") — повторяю первичный скан с маской ", ") — repeating the primary scan with mask ", "…", "…",
        ),
        // #2031
        arrayOf(
            "чтение сокета: ", "socket read: ", ": ", ": ", "", "",
        ),
        // #189
        arrayOf(
            "чужой VPN: ", "foreign VPN: ", " (active=", " (active=", ", routes=", ", routes=", ", addrs=", ", addrs=", ", ", ", ",
        ),
        // #2013
        arrayOf(
            "экран погашен, трафика нет ", "screen off, no traffic for ", " с — keepalive ", " s — keepalive ", " с", " s",
        ),
        // #442
        arrayOf(
            "экран: шаг «", "screen: step \"", "» — ", "\" — ", " мс", " ms",
        ),
        // #14
        arrayOf(
            "• второй выход: ", "• second exit: ", "", "",
        ),
        // #13
        arrayOf(
            "• настройки: ", "• settings: ", " (приложений в туннеле: ", " (apps in tunnel: ", ", выход по приложениям: ", ", app exits: ", ")", ")",
        ),
        // #28
        arrayOf(
            "• не вошло (слишком большое): ", "• did not fit (too big): ", "", "",
        ),
        // #302
        arrayOf(
            "• сравнение прервалось: ", "• comparison aborted: ", "\n", "\n",
        ),
        // #20
        arrayOf(
            "• тройки точек: Wi-Fi — ", "• top-three endpoints: Wi-Fi — ", ", мобильная сеть — ", ", mobile — ", "", "",
        ),
    )
}
