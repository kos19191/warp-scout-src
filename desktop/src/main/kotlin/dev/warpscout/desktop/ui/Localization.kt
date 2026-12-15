package dev.warpscout.desktop.ui

import androidx.compose.material3.Text as MaterialText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.TextUnit
import dev.warpscout.desktop.storage.InterfaceLanguage

/** One source of truth for the UI language; defaults to Russian for existing installs. */
val LocalUiLanguage = staticCompositionLocalOf { InterfaceLanguage.RU }

/** Phrase catalogue shared by every desktop screen. Untranslated operational/debug text is left intact. */
object DesktopStrings {
    private val en = mapOf(
        "Главная" to "Home", "Подбор" to "Scan", "Маршруты" to "Routes", "Настройки" to "Settings", "Журнал" to "Log",
        "Русский" to "Russian", "English" to "English", "Язык интерфейса" to "Interface language",
        "Идёт подбор…" to "Scanning…", "Подключение…" to "Connecting…", "Переподключение…" to "Reconnecting…", "Ошибка" to "Error",
        "Сменить тему" to "Toggle theme", "Свернуть в трей" to "Minimize to tray", "Шрифт" to "Font", "Тема" to "Theme",
        "Свет" to "Light", "Тьма" to "Dark", "В трей" to "To tray", "Закрыть" to "Close",
        "Нужны права администратора" to "Administrator privileges required",
        "Перезапустить от администратора и подключиться" to "Restart as administrator and connect",
        "Устройство /dev/net/tun недоступно" to "The /dev/net/tun device is unavailable",
        "Драйвер wintun.dll не найден" to "The wintun.dll driver was not found",
        "Проверить снова" to "Check again", "Внешний AmneziaWG не найден" to "External AmneziaWG was not found",
        "Включить встроенный" to "Enable built-in", "Скачать AWG" to "Download AWG", "Обновление WilyScout" to "WilyScout update",
        "Скрыть" to "Hide", "Обновить сейчас" to "Update now", "Релиз" to "Release", "не определён" to "unknown",
        "Подключён" to "Connected", "Подбираю рабочую точку…" to "Finding a working endpoint…", "Подключаюсь…" to "Connecting…",
        "Меняю точку входа…" to "Switching endpoint…", "Туннель выключен" to "Tunnel is off", "Выключить туннель" to "Disconnect",
        "Остановить подбор" to "Stop scan", "Отменить подключение" to "Cancel connection", "Найти точку и подключиться" to "Find endpoint and connect",
        "Включить туннель" to "Connect tunnel", "Весь трафик в туннеле" to "All traffic through the tunnel",
        "По спискам · выбранные категории в туннеле" to "By lists · selected categories through the tunnel",
        "Вручную · свой список адресов" to "Manual · custom address list", "Весь трафик" to "All traffic", "По спискам" to "By lists", "Вручную" to "Manual",
        "Туннель поднят, маршруты применяются" to "Tunnel is up; routes are being applied",
        "Маршруты не применяются: туннель выключен" to "Routes are inactive: the tunnel is off",
        "Россия · всё остальное через туннель" to "Russia · everything else through the tunnel",
        "Проверьте: российские сайты должны открываться без туннеля, зарубежные — через него." to "Check that Russian sites open outside the tunnel and international sites through it.",
        "Готовность туннеля" to "Tunnel status", "Подбор и DPI" to "Scan and DPI", "Дизайн и .conf" to "Design and .conf",
        "Вниз" to "Down", "Вверх" to "Up", "Время" to "Time", "активен" to "active", "Стоп" to "Stop",
        "Лучшие конфиги (Топ-3)" to "Best configs (Top 3)", "Переключение одним нажатием без скана" to "Switch instantly without scanning",
        "Обновить" to "Refresh", "работает" to "working", "Настройки / импорт .conf" to "Settings / import .conf",
        "Почему так и что делать:" to "Why this happened and what to do:", "Поиск по журналу…" to "Search log…",
        "Журнал скопирован в буфер обмена" to "Log copied to clipboard", "Копировать журнал" to "Copy log", "Сохранить журнал" to "Save log",
        "Падения приложения" to "Application crashes", "Очистить журнал" to "Clear log",
        "Падений не зафиксировано. Сюда попадают необработанные ошибки, из-за которых окно закрывается." to "No crashes recorded. Unhandled errors that close the window appear here.",
        "Падения (последние 3)" to "Crashes (last 3)", "Отчёт о падениях скопирован" to "Crash report copied", "Скопировать" to "Copy",
        "Журнал пуст. Нажмите кнопку подключения на «Главной» или запустите подбор — каждый шаг появится здесь." to "The log is empty. Connect from Home or start a scan; each step will appear here.",
        "Свои сайты" to "Custom sites", "Через WARP" to "Through WARP", "Через 2-й выход" to "Through exit 2", "Трекеры, заблокированные в РФ" to "Trackers blocked in Russia",
        "Добавить" to "Add", "Убрать" to "Remove", "Быстро добавить:" to "Quick add:", "Применить" to "Apply", "Готово" to "Done",
        "ЗАЩИЩЕНО" to "PROTECTED", "ПОДБОР…" to "SCANNING…", "ПОДКЛЮЧЕНИЕ" to "CONNECTING", "ПЕРЕКЛЮЧЕНИЕ" to "SWITCHING", "ОШИБКА" to "ERROR",
        "ВКЛЮЧИТЬ" to "CONNECT", "ПОДОБРАТЬ" to "SCAN", "нажмите на щит" to "tap the shield", "Второй выход" to "Second exit",
        "Схема маршрута" to "Route map", "Двойной туннель →" to "Double tunnel →", "Настроить →" to "Configure →", "Вы" to "You",
        "Распределение трафика" to "Traffic routing", "Только локальная сеть" to "Local network only", "Всё, кроме выбранных списков" to "Everything except selected lists",
        "Всё, кроме указанных CIDR" to "Everything except listed CIDRs", "Весь зарубежный трафик" to "All international traffic",
        "Списки не выбраны" to "No lists selected", "Выключен" to "Off", "Напрямую:" to "Direct:", "Через WARP:" to "Through WARP:",
        "Открыть окно" to "Open window", "Через WARP (основной туннель)" to "Through WARP (primary tunnel)",
        "Собрать маршруты WARP и применить" to "Build WARP routes and apply", "Сохранить и применить маршруты" to "Save and apply routes",
        "AllowedIPs (CIDR через запятую)" to "AllowedIPs (comma-separated CIDRs)", "Проверить" to "Check",
        "Получить ключ без аккаунта" to "Get a key without an account", "Скрыть вход" to "Hide sign-in", "Свой аккаунт" to "My account",
        "Пароль Proton" to "Proton password", "Отмена" to "Cancel", "Выберите .conf или ключ Amnezia" to "Choose a .conf file or Amnezia key",
        "Загрузить .conf" to "Load .conf", "Буфер обмена пуст" to "Clipboard is empty", "Сохранить текущий" to "Save current",
        "Свои конфиги" to "My configs", "Включить" to "Enable", "Сохранить из буфера" to "Save from clipboard", "Название" to "Name",
        "Сохранить название" to "Save name", "Удалить" to "Delete", "Добавить свой выход" to "Add custom exit", "Свернуть" to "Collapse",
        "Сервер" to "Server", "Скрыть сервер" to "Hide server", "Скрыть свои сайты" to "Hide custom sites", "Собрать адреса" to "Build routes",
        "Подбор точки входа Cloudflare WARP" to "Find a Cloudflare WARP endpoint", "Пул" to "Pool", "Полный" to "Full", "Свой" to "Custom",
        "Точек для скана" to "Endpoints to scan", "Профили шума (AmneziaWG)" to "Noise profiles (AmneziaWG)",
        "Приоритет подбора (ядро 1.10.51)" to "Scan priority (core 1.10.51)", "Учитывать белые списки (SNI из сети)" to "Consider allowlists (network SNI)",
        "Проверять сайты" to "Check websites", "Проверять топ-3 изнутри туннеля" to "Test the top 3 through the tunnel",
        "Подобрать и подключить" to "Scan and connect", "Полный скан" to "Full scan", "Что реально открывается" to "What actually works",
        "Проверка из-под активного туннеля" to "Test through the active tunnel", "Проверка по текущей сети" to "Test current network",
        "Проверяю…" to "Checking…", "Проверить сайты и DNS" to "Check websites and DNS", "Скорость" to "Speed",
        "Ошибка замера: ${'$'}{sp.error}" to "Speed test error: ${'$'}{sp.error}", "ошибка" to "error", "Обход DPI (ByeDPI)" to "DPI bypass (ByeDPI)",
        "Остановить ByeDPI" to "Stop ByeDPI", "Запустить ByeDPI" to "Start ByeDPI", "Подобрать стратегию" to "Find a strategy",
        "Напрямую vs ByeDPI" to "Direct vs ByeDPI", "нужен WARP" to "WARP required", "прокси мешает" to "proxy interferes", "нет прокси" to "no proxy",
        "Прокси для Telegram (MTProto)" to "Telegram proxy (MTProto)", "Ищу…" to "Searching…", "Найти MTProto-прокси" to "Find MTProto proxy",
        "Выберите Telegram.exe" to "Choose Telegram.exe", "Указать Telegram.exe" to "Browse for Telegram.exe", "Авто" to "Auto", "В Telegram" to "Open in Telegram",
        "Копировать" to "Copy", "Обновления программы" to "App updates", "Проверить обновления" to "Check for updates", "Проверить ещё раз" to "Check again",
        "Проверять обновления при запуске" to "Check for updates on startup", "Получать пререлизы (preview)" to "Receive preview updates",
        "Движок туннеля" to "Tunnel engine", "Сеть и DNS" to "Network and DNS", "DNS серверы" to "DNS servers", "Сохранить и применить" to "Save and apply",
        "Быстрый старт" to "Quick start", "Показать окно быстрого старта снова" to "Show quick start again", "Ключ WARP вручную" to "Manual WARP key",
        "Ключ WARP" to "WARP key", "Очистить" to "Clear", "Диагностика сети" to "Network diagnostics", "Проверить интернет" to "Test internet",
        "Проверить фильтрацию" to "Test filtering", "Показать расход памяти в журнале" to "Show memory usage in log",
        "Оформление и шрифты для ПК" to "Appearance and fonts", "Стиль интерфейса" to "Interface style", "Пастельный оттенок" to "Pastel color",
        "Неоновое сочетание" to "Neon combination", "Тема оформления" to "Color theme", "Масштаб шрифта и интерфейса" to "UI and font scale",
        "Приложение и Linux" to "App and Linux", "Приложение и Windows" to "App and Windows", "Запускать вместе с Linux" to "Start with Linux",
        "Запускать вместе с Windows" to "Start with Windows", "Подключаться автоматически при запуске" to "Connect automatically on startup",
        "Сворачивать в трей при закрытии окна" to "Minimize to tray when closing the window", "Меньше движения (лёгкий режим)" to "Reduce motion (light mode)",
        "Отключать туннель при выходе" to "Disconnect tunnel on exit", "Фоновый подбор по расписанию" to "Scheduled background scan",
        "Выкл" to "Off", "6 ч" to "6 h", "12 ч" to "12 h", "24 ч" to "24 h",
        "Экспорт и импорт конфигов" to "Config export and import", "Сохранить конфигурацию" to "Save configuration", "Сохранить" to "Save",
        "Импортировать .conf файл" to "Import .conf file", "Импорт файла" to "Import file", "Вставить текст" to "Paste text",
        "Резервная копия и файлы" to "Backup and files", "Сохранить резервную копию" to "Save backup", "Сохранить бекап" to "Save backup",
        "Восстановить резервную копию" to "Restore backup", "Восстановить" to "Restore", "Открыть папку данных" to "Open data folder",
        "Очистить Топ-3" to "Clear Top 3", "Сброс к настройкам по умолчанию" to "Reset to defaults", "Сбросить всё" to "Reset all",
        "Сбросить всё к настройкам по умолчанию?" to "Reset everything to defaults?", "Развернуть" to "Expand",
        "Выбор сохраняется и применяется сразу ко всем экранам." to "Your choice is saved and applied across all screens.",
        "Схема маршрута" to "Route map", "Транспорт (обход ТСПУ для 2-го выхода)" to "Transport (bypass ISP filtering for exit 2)",
        "Второй выход активен: ${'$'}{state.tunnel.secondExitServer}${'$'}modeTag${'$'}checkPart" to "Second exit active: ${'$'}{state.tunnel.secondExitServer}${'$'}modeTag${'$'}checkPart",
        "Второй выход не ответил — трафик идёт через WARP" to "The second exit did not respond; traffic is routed through WARP",
        "Выход через узел РФ (${'$'}{state.tunnel.exitInfo.colo}) — YouTube/Telegram могут резаться" to "Exit via a Russian node (${'$'}{state.tunnel.exitInfo.colo}) — YouTube/Telegram may be restricted",
        "Искать Европу" to "Find a European endpoint", "Обход DPI" to "DPI bypass", "Другая точка" to "Another endpoint",
        "Проверить сайты" to "Check websites", "Включить туннель" to "Enable tunnel",
        "Лучшие конфиги (Топ-3)" to "Best configs (Top 3)",
        "Пока пусто. Добавьте домен — он появится здесь фишкой." to "Nothing here yet. Add a domain and it will appear here as a chip.",
        "Собрано адресов: ${'$'}resolvedCount — они идут через туннель." to "Routes built: ${'$'}resolvedCount addresses will use the tunnel.",
        "Адреса ещё не собраны — нажмите «Применить»." to "Routes have not been built yet — click Apply.",
        "Через WARP (основной туннель)" to "Through WARP (primary tunnel)",
        "Что пускать через основной туннель WARP. Списки, отмеченные во «Втором выходе», автоматически переходят туда." to "Choose what uses the primary WARP tunnel. Lists assigned to the second exit are routed there automatically.",
        "Собрать маршруты WARP и применить" to "Build WARP routes and apply",
        "Маршруты ещё не собраны — нажмите «Собрать маршруты WARP и применить» (списки скачаются автоматически)." to "Routes have not been built — choose Build WARP routes and apply (lists download automatically).",
        "Бесплатные и платные .conf из кабинета ProtonVPN — добавляется в 1 клик как 2-й выход поверх WARP (обход ТСПУ)." to "Free and paid ProtonVPN .conf profiles can be added in one click as a second exit over WARP (ISP-filter bypass).",
        "Открыть страницу WireGuard-конфигов ProtonVPN" to "Open ProtonVPN WireGuard configs",
        "Выберите файл ProtonVPN (.conf)" to "Choose a ProtonVPN (.conf) file", "Как 2-й выход" to "Use as exit 2", "Вместо WARP" to "Instead of WARP",
        "Подключаться ко 2-му выходу через WARP" to "Connect to exit 2 through WARP",
        "Какие списки отправлять через 2-й выход:" to "Choose which lists use exit 2:",
        "Собрать адреса и применить" to "Build routes and apply", "Проверить" to "Check",
        "Ключ ProtonVPN (встроенный генератор)" to "ProtonVPN key (built-in generator)",
        "Войти и выпустить ключ" to "Sign in and generate key", "Подтвердить 2FA и получить ключ" to "Confirm 2FA and get key",
        "Конфиг 2-го сервера (.conf или ключ Amnezia vpn://…)" to "Exit 2 config (.conf or Amnezia vpn://… key)",
        "Свои выходы · разным спискам разные страны" to "Custom exits · different countries for different lists",
        "Пока один выход (Второй). Добавьте ещё — и у каждого будет свой сервер и свой список " to "There is one exit (the second exit) so far. Add more to give each one its own server and lists ",
        "Свои домены и подсети для этого выхода" to "Custom domains and subnets for this exit",
        "При пересечении списков побеждает верхний выход. Адрес самого сервера всегда идёт мимо " to "When lists overlap, the exit higher in the list wins. The server's own address always bypasses it ",
        "Подбор точки входа Cloudflare WARP" to "Find a Cloudflare WARP endpoint",
        "Настоящий WireGuard/AWG handshake, сравнение профилей шума и проверка сайтов изнутри." to "Real WireGuard/AWG handshakes, noise-profile comparison, and in-tunnel website checks.",
        "Порты (пусто — все порты WARP)" to "Ports (leave blank for all WARP ports)",
        "Мусорные параметры AWG: Jc / Jmin / Jmax" to "AWG junk parameters: Jc / Jmin / Jmax",
        "Приоритет подбора (ядро 1.10.51)" to "Scan priority (core 1.10.51)",
        "Если провайдер ограничивает сеть белым списком — подбирает SNI-шум с учётом разрешённых доменов" to "If your ISP uses an allowlist, SNI noise is tuned to account for permitted domains.",
        "Поднимает туннель на время теста и выбирает точку по реально открытым сайтам" to "Temporarily brings up the tunnel and selects an endpoint based on sites that actually load.",
        "Последний подбор: ${'$'}{Formatters.dateTimeOf(s.lastTuneAtMs)} (${'$'}{Formatters.duration(s.lastTuneDurationSec.toLong())}) · ${'$'}{s.lastTuneSummary}" to "Last scan: ${'$'}{Formatters.dateTimeOf(s.lastTuneAtMs)} (${'$'}{Formatters.duration(s.lastTuneDurationSec.toLong())}) · ${'$'}{s.lastTuneSummary}",
        "Встроенный ciadpi.exe (Windows-стратегии + PAC без драйверов)" to "Built-in ciadpi.exe (Windows strategies + PAC, no drivers)",
        "Автонастройка прокси Windows (PAC)" to "Automatic Windows proxy configuration (PAC)",
        "Домены в PAC (${'$'}domainsCount)" to "Domains in PAC (${'$'}domainsCount)", "Настроить домены PAC" to "Configure PAC domains",
        "Домены через ByeDPI SOCKS5 (через запятую)" to "Domains routed through ByeDPI SOCKS5 (comma-separated)",
        "По умолчанию (YouTube + Discord)" to "Default (YouTube + Discord)",
        "Автоподбор бесплатных Fake-TLS (ee…) прокси из обновляемых списков с проверкой пинга с вашего ПК" to "Automatically find free Fake-TLS (ee…) proxies from updated lists and test latency from your PC.",
        "Ссылка прокси скопирована (подойдёт и для телефона)" to "Proxy link copied (you can also use it on your phone)",
        "Текущая версия: v${'$'}{upd.currentVersion} · ${'$'}{upd.installKind.title}" to "Current version: v${'$'}{upd.currentVersion} · ${'$'}{upd.installKind.title}",
        "Автоматически уведомляет о новых сборках Windows в GitHub Releases" to "Automatically notifies you about new Windows builds on GitHub Releases",
        "Включает обновления канала desktop-windows-preview с ранними исправлениями" to "Enables updates from the desktop-windows-preview channel with early fixes",
        "По умолчанию работает собственный туннель WilyScout (Wintun + ядро :core) — без сторонних программ." to "Uses WilyScout's built-in tunnel (Wintun + :core) by default — no third-party software required.",
        "Применяются при следующем подключении или по кнопке «Применить»." to "Applied on the next connection or when you click Apply.",
        "Окно показывается один раз после установки. Если вы закрыли его, не читая, " to "This window appears once after installation. If you closed it without reading, ",
        "его можно открыть снова — оно не меняет настройки без вашего выбора." to "you can open it again; it will not change settings unless you choose to.",
        "Ключи запрашиваются автоматически" to "Keys are requested automatically", "Задан — используется, если зеркала недоступны" to "Set — used when key mirrors are unavailable",
        "Короткое окно при первом запуске: что делает программа и какой пресет выбран." to "A short first-run tour explaining what the app does and which preset is active.",
        "Сначала проверяется обычный интернет (DNS, TCP, TLS, HTTPS до крупных сайтов), затем — " to "First, regular internet access is checked (DNS, TCP, TLS, HTTPS to major sites), then ",
        "доступность самих серверов WARP. Так видно, виноват провайдер или настройки." to "WARP server access is checked, helping identify whether the ISP or settings are the cause.",
        "4 стиля и анимации из WilyScout 1.10.51, ручной ввод масштаба 70–200% в реальном времени." to "Four visual styles and animations from WilyScout 1.10.51, with live 70–200% scaling.",
        "Отключите, если отдельные сервисы (например OpenAI) ругаются на IPv6" to "Disable this if some services (for example, OpenAI) have problems with IPv6.",
        "Подключается автоматически при запуске" to "Connects automatically at startup", "Туннель остаётся работать в фоне, управление через иконку в трее" to "The tunnel keeps running in the background; control it from the tray icon.",
        "Без вращения кольца и бегущей линии маршрута — ровные кадры на слабых ПК и встроенной графике" to "Disables the spinning ring and moving route line for smoother performance on low-end PCs and integrated graphics.",
        "Перенос подобранной конфигурации в AmneziaWG, WireGuard или Clash." to "Export the selected configuration to AmneziaWG, WireGuard, or Clash.",
        "Настройки, Топ-3, активный конфиг и ключи в один JSON-файл." to "Save settings, Top 3, active config, and keys in one JSON file.",
        "Тёмная" to "Dark", "Светлая" to "Light", "Системная" to "System",
        "Премиум" to "Premium", "Нежный" to "Soft", "Стекло" to "Glass", "Классический" to "Classic",
        "Лаванда" to "Lavender", "Мята" to "Mint", "Персик" to "Peach", "Небо" to "Sky", "Роза" to "Rose", "Ваниль" to "Vanilla",
        "Универсальный" to "Balanced", "Скорость" to "Speed", "Доступность" to "Availability", "Зарубеж" to "International", "Стабильность" to "Stability",
        "Проверяю обновления…" to "Checking for updates…", "Проверяю…" to "Checking…", "Подключён" to "Connected",
        "Ошибка записи: ${'$'}{it.message}" to "Write error: ${'$'}{it.message}", "Сохранено: ${'$'}{file.name}" to "Saved: ${'$'}{file.name}",
        "Журнал сохранён: ${'$'}{file.name}" to "Log saved: ${'$'}{file.name}", "Сеть определяется…" to "Detecting network…",
        "Подбор и DPI" to "Scan and DPI", "Дизайн и .conf" to "Design and .conf", "Настройки / импорт .conf" to "Settings / import .conf",
        "Свои точки (по строке)" to "Custom endpoints (one per line)", "например: 500, 943, 2408, 4500" to "e.g. 500, 943, 2408, 4500",
        "Профили шума (AmneziaWG)" to "Noise profiles (AmneziaWG)", "Полный скан" to "Full scan",
        "Последний подбор: ${'$'}{Formatters.dateTimeOf(s.lastTuneAtMs)} (${ '$' }{Formatters.duration(s.lastTuneDurationSec.toLong())}) · ${'$'}{s.lastTuneSummary}" to "Last scan: ${'$'}{Formatters.dateTimeOf(s.lastTuneAtMs)} (${ '$' }{Formatters.duration(s.lastTuneDurationSec.toLong())}) · ${'$'}{s.lastTuneSummary}",
        "Убедитесь, что в Настройках указан DNS 1.1.1.1 / 8.8.8.8 и туннель включён." to "Make sure DNS 1.1.1.1 / 8.8.8.8 is set in Settings and the tunnel is connected.",
        "Нажмите «Проверить сайты и DNS», чтобы увидеть, что реально открывается прямо сейчас." to "Click Check websites and DNS to see which sites are reachable right now.",
        "Флаги ciadpi.exe" to "ciadpi.exe flags", "Пускать ByeDPI мимо WARP (-I)" to "Route ByeDPI outside WARP (-I)",
        "Привязывает исходящие соединения к IP физической сетевой карты, чтобы не слать DPI-трафик внутрь туннеля" to "Binds outgoing connections to the physical network adapter IP so DPI traffic does not enter the tunnel.",
        "Установить ${'$'}{upd.available.version}" to "Install ${'$'}{upd.available.version}", "Перезапустить от имени администратора" to "Restart as administrator",
        "Путь к amneziawg.exe (пусто — автопоиск)" to "Path to amneziawg.exe (blank for automatic detection)", "Указать файл" to "Browse…",
        "Keepalive, с (0 = выкл)" to "Keepalive, seconds (0 = off)", "Нужно, если сеть закрыта: не отвечают зеркала ключей и официальная регистрация. " to "Needed if the network is restricted and key mirrors or official registration do not respond. ",
        "Нажмите на процент и введите число 70–200 (меняется сразу) · Ctrl + / - / 0" to "Click the percentage and enter 70–200 (applies immediately) · Ctrl + / - / 0",
        "Журналы, скачанные списки allow-domains и резервные копии не удаляются." to "Logs, downloaded allowlists, and backups will not be deleted.",
        "Вставьте содержимое [Interface] ... [Peer] ..." to "Paste the [Interface] ... [Peer] ... configuration text.",
        "Добро пожаловать в WilyScout" to "Welcome to WilyScout",
        "Программа сама находит рабочий сервер WARP и поднимает туннель — вводить ничего не нужно." to "WilyScout finds a working WARP server and starts the tunnel automatically — no setup required.",
        "Быстрый старт: Россия · всё" to "Quick start: Russia · all",
        "Это окно показывается один раз. Вернуть его можно в «Настройках»." to "This window appears once. You can reopen it from Settings.",
        "Сайт или подсеть, которым нужен свой выход. Списки категорий работают как раньше — " to "A site or subnet to route through a custom exit. Category lists continue to work as before — ",
        "Выберите кнопками, какие списки сайтов отправлять через второй сервер — всё остальное останется в WARP." to "Choose which site lists use the second server; all other traffic stays on WARP.",
        "Провайдер (ТСПУ) видит только WARP и не режет WireGuard UDP 51820 — надёжнее в России." to "Your ISP sees only WARP and does not block WireGuard UDP 51820 — more reliable in Russia.",
        "Логин / Email Proton" to "Proton login / email", "6-значный код 2FA (TOTP)" to "6-digit 2FA code (TOTP)",
        "Вставить .conf / vpn://" to "Paste .conf / vpn://", "Сохранить текущий" to "Save current",
        "Пока пусто. Загрузите .conf или ключ Amnezia выше — профиль сохранится здесь, и между " to "Nothing here yet. Load a .conf or Amnezia key above to save a profile here and switch between ",
        "Профиль «${'$'}{editing.name}»" to "Profile “${'$'}{editing.name}”", "Удаление убирает профиль только из списка: если он сейчас во Втором выходе, " to "Deleting removes the profile from this list only. If it is currently used by the second exit, ",
        "Настроить вручную" to "Configure manually"
    )

    private val fragments = en.entries.sortedByDescending { it.key.length }

    fun translate(text: String, language: InterfaceLanguage): String {
        if (language == InterfaceLanguage.RU || text.isBlank()) return text
        en[text]?.let { return it }
        var result = text
        for ((ru, english) in fragments) {
            if (ru.length >= 4 && result.contains(ru)) result = result.replace(ru, english)
        }
        return result
    }
}

/** Text wrapper used by all desktop screens. Exact phrases and known fragments are localized centrally. */
@Composable
fun Text(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontSize: TextUnit = TextUnit.Unspecified,
    fontStyle: FontStyle? = null,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    letterSpacing: TextUnit = TextUnit.Unspecified,
    textDecoration: TextDecoration? = null,
    textAlign: TextAlign? = null,
    lineHeight: TextUnit = TextUnit.Unspecified,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    maxLines: Int = Int.MAX_VALUE,
    minLines: Int = 1,
    onTextLayout: (TextLayoutResult) -> Unit = {},
    style: TextStyle = androidx.compose.material3.LocalTextStyle.current
) {
    MaterialText(
        text = DesktopStrings.translate(text, LocalUiLanguage.current), modifier = modifier, color = color,
        fontSize = fontSize, fontStyle = fontStyle, fontWeight = fontWeight, fontFamily = fontFamily,
        letterSpacing = letterSpacing, textDecoration = textDecoration, textAlign = textAlign,
        lineHeight = lineHeight, overflow = overflow, softWrap = softWrap, maxLines = maxLines,
        minLines = minLines, onTextLayout = onTextLayout, style = style
    )
}

@Composable
fun Text(
    text: AnnotatedString,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontSize: TextUnit = TextUnit.Unspecified,
    fontStyle: FontStyle? = null,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    letterSpacing: TextUnit = TextUnit.Unspecified,
    textDecoration: TextDecoration? = null,
    textAlign: TextAlign? = null,
    lineHeight: TextUnit = TextUnit.Unspecified,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    maxLines: Int = Int.MAX_VALUE,
    minLines: Int = 1,
    onTextLayout: (TextLayoutResult) -> Unit = {},
    style: TextStyle = androidx.compose.material3.LocalTextStyle.current
) {
    MaterialText(
        text = text, modifier = modifier, color = color, fontSize = fontSize, fontStyle = fontStyle,
        fontWeight = fontWeight, fontFamily = fontFamily, letterSpacing = letterSpacing,
        textDecoration = textDecoration, textAlign = textAlign, lineHeight = lineHeight,
        overflow = overflow, softWrap = softWrap, maxLines = maxLines, minLines = minLines,
        onTextLayout = onTextLayout, style = style
    )
}
