package dev.warpscout.desktop.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.warpscout.core.config.ConfTarget
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.presets.Presets
import dev.warpscout.core.report.ConfigExport
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.storage.DesignStyle
import dev.warpscout.desktop.storage.GlassTone
import dev.warpscout.desktop.storage.InterfaceLanguage
import dev.warpscout.desktop.storage.SoftTone
import dev.warpscout.desktop.storage.ThemeMode
import dev.warpscout.desktop.tunnel.EngineLocator
import dev.warpscout.desktop.update.AppUpdater

/**
 * Вкладка «Настройки»: движок AmneziaWG, параметры сети (DNS/MTU/Keepalive/IPv6),
 * поведение Windows (автозапуск, трей, расписание, тема), экспорт/импорт конфига и резервные копии.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val s = state.settings
    var showImportDialog by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf("") }
    var showResetDialog by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        WarpCard {
            SectionHeader(
                title = "Язык интерфейса",
                subtitle = "Выбор сохраняется и применяется сразу ко всем экранам."
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                InterfaceLanguage.entries.forEach { language ->
                    FilterChip(
                        selected = s.interfaceLanguage == language,
                        onClick = { controller.updateSettings { it.copy(interfaceLanguage = language) } },
                        label = { Text(language.title) }
                    )
                }
            }
        }

        // --- 0. Обновления из GitHub Releases ---
        val upd = state.update
        WarpCard(
            borderColor = if (upd.available != null) warp.accentOrange.copy(alpha = 0.55f)
            else MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
        ) {
            SectionHeader(
                title = "Обновления программы",
                subtitle = "Текущая версия: v${upd.currentVersion} · ${upd.installKind.title}"
            )

            if (upd.statusMessage.isNotBlank()) {
                StatusPill(
                    text = upd.statusMessage,
                    dotColor = when {
                        upd.error != null -> warp.error
                        upd.warning != null -> warp.accentOrange
                        upd.available != null -> warp.accentOrange
                        upd.checking || upd.downloading || upd.installing -> warp.accentOrange
                        else -> warp.ok
                    }
                )
            }

            if (upd.downloading) {
                if (upd.totalBytes > 0L) {
                    LinearProgressIndicator(
                        progress = { upd.progressFraction },
                        modifier = Modifier.fillMaxWidth().height(5.dp),
                        color = warp.accentOrange
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth().height(5.dp),
                        color = warp.accentOrange
                    )
                }
            } else if (upd.installing) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(5.dp),
                    color = warp.ok
                )
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (upd.available != null) {
                    Button(
                        onClick = { controller.downloadAndInstallUpdate() },
                        enabled = !upd.busy,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
                    ) {
                        Icon(Icons.Rounded.SystemUpdateAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Установить ${upd.available.version}", style = MaterialTheme.typography.labelMedium)
                    }
                } else {
                    FilledTonalButton(
                        onClick = { controller.checkForUpdates(manual = true) },
                        enabled = !upd.busy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (upd.checking) "Проверяю…" else "Проверить обновления",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                }

                OutlinedButton(
                    onClick = {
                        val url = upd.available?.htmlUrl?.takeIf { it.isNotBlank() } ?: AppUpdater.releasesPageUrl()
                        DesktopPlatform.openUrl(url)
                    }
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("GitHub", style = MaterialTheme.typography.labelMedium)
                }
            }

            if (upd.available != null) {
                TextButton(
                    onClick = { controller.checkForUpdates(manual = true) },
                    enabled = !upd.busy,
                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp)
                ) {
                    Text("Проверить ещё раз", style = MaterialTheme.typography.labelSmall)
                }
            }

            SettingSwitchRow(
                title = "Проверять обновления при запуске",
                subtitle = "Автоматически уведомляет о новых сборках Windows в GitHub Releases",
                checked = s.autoCheckUpdates,
                onCheckedChange = { v -> controller.updateSettings { it.copy(autoCheckUpdates = v) } }
            )
            SettingSwitchRow(
                title = "Получать пререлизы (preview)",
                subtitle = "Включает обновления канала desktop-windows-preview с ранними исправлениями",
                checked = s.includePrereleaseUpdates,
                onCheckedChange = { v -> controller.updateSettings { it.copy(includePrereleaseUpdates = v) } }
            )
        }

        // --- 1. Режим туннеля (встроенный Wintun по умолчанию / внешний AmneziaWG) ---
        AccordionWarpCard(
            title = "Движок туннеля",
            subtitle = "По умолчанию работает собственный туннель WilyScout (Wintun + ядро :core) — без сторонних программ.",
            initiallyExpanded = true
        ) {

            dev.warpscout.desktop.storage.TunnelBackendMode.entries.forEach { mode ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = s.backendMode == mode,
                        onClick = { controller.updateSettings { it.copy(backendMode = mode) } }
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            mode.title,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(mode.subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            if (s.backendMode == dev.warpscout.desktop.storage.TunnelBackendMode.BUILTIN_WINTUN) {
                val isLinux = dev.warpscout.desktop.tunnel.WindowsAutostart.isLinux()
                StatusPill(
                    text = if (state.wintunReady) {
                        val drv = if (isLinux) "Linux TUN (/dev/net/tun)" else "wintun.dll"
                        val priv = if (state.isElevated) (if (isLinux) " · root/CAP_NET_ADMIN" else " · права админа") else ""
                        "Встроенный $drv готов$priv"
                    } else {
                        if (isLinux) "/dev/net/tun недоступен (нужен модуль ядра tun)"
                        else "wintun.dll не найден (нужен в bin/ при запуске из исходников)"
                    },
                    dotColor = if (state.wintunReady) warp.ok else warp.error
                )
                if (!state.isElevated) {
                    OutlinedButton(
                        onClick = { controller.relaunchAsAdministrator(autoConnect = false) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.AdminPanelSettings, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Перезапустить от имени администратора", style = MaterialTheme.typography.labelMedium)
                    }
                }
            } else {
                StatusPill(
                    text = if (state.engine.available)
                        "${state.engine.kind.title} · ${state.engine.sourceLabel}"
                    else "Не найден — установите AmneziaWG",
                    dotColor = if (state.engine.available) warp.ok else warp.error
                )

                if (state.engine.tunnelExe != null) {
                    Text(
                        state.engine.tunnelExe.absolutePath,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                OutlinedTextField(
                    value = s.customEnginePath,
                    onValueChange = { v -> controller.updateSettings { it.copy(customEnginePath = v) } },
                    label = { Text("Путь к amneziawg.exe (пусто — автопоиск)") },
                    placeholder = { Text("C:\\Program Files\\AmneziaWG\\amneziawg.exe") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    textStyle = MaterialTheme.typography.bodySmall
                )

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            DesktopPlatform.chooseOpenFile("Выберите amneziawg.exe")?.let { file ->
                                controller.updateSettings { it.copy(customEnginePath = file.absolutePath) }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Указать файл", style = MaterialTheme.typography.labelMedium)
                    }
                    FilledTonalButton(
                        onClick = { DesktopPlatform.openUrl(EngineLocator.AMNEZIAWG_RELEASES_URL) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Скачать AWG", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }

            SettingSwitchRow(
                title = "Автоматически запрашивать UAC при подключении",
                subtitle = if (state.isElevated) "Приложение уже запущено с правами администратора"
                else "Если запущено без прав админа — предложит перезапуск с UAC и сразу подключится",
                checked = s.autoElevateUac,
                onCheckedChange = { v -> controller.updateSettings { it.copy(autoElevateUac = v) } }
            )
        }

        // --- 2. Сеть и DNS ---
        AccordionWarpCard(
            title = "Сеть и DNS",
            subtitle = "Применяются при следующем подключении или по кнопке «Применить».",
            initiallyExpanded = false
        ) {

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Presets.DNS.take(3).forEachIndexed { idx, preset ->
                    FilterChip(
                        selected = s.dnsPresetIndex == idx,
                        onClick = {
                            controller.updateSettings {
                                it.copy(dnsPresetIndex = idx, customDns = preset.servers.joinToString(", "))
                            }
                        },
                        label = { Text(preset.name, style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            OutlinedTextField(
                value = s.customDns,
                onValueChange = { v -> controller.updateSettings { it.copy(customDns = v, dnsPresetIndex = -1) } },
                label = { Text("DNS серверы") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                textStyle = MaterialTheme.typography.bodySmall
            )

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                var mtuText by remember(s.mtu) { mutableStateOf(s.mtu.toString()) }
                var kaText by remember(s.keepalive) { mutableStateOf(s.keepalive.toString()) }
                OutlinedTextField(
                    value = mtuText,
                    onValueChange = { raw ->
                        mtuText = raw.filter { it.isDigit() }
                        mtuText.toIntOrNull()?.takeIf { it in 1000..1500 }?.let { m ->
                            controller.updateSettings { it.copy(mtu = m) }
                        }
                    },
                    label = { Text("MTU") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    textStyle = MaterialTheme.typography.bodySmall
                )
                OutlinedTextField(
                    value = kaText,
                    onValueChange = { raw ->
                        kaText = raw.filter { it.isDigit() }
                        kaText.toIntOrNull()?.takeIf { it in 0..120 }?.let { k ->
                            controller.updateSettings { it.copy(keepalive = k) }
                        }
                    },
                    label = { Text("Keepalive, с (0 = выкл)") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    textStyle = MaterialTheme.typography.bodySmall
                )
            }

            SettingSwitchRow(
                title = "Отдавать IPv6-адрес",
                subtitle = "Отключите, если отдельные сервисы (например OpenAI) ругаются на IPv6",
                checked = s.enableIpv6,
                onCheckedChange = { v -> controller.updateSettings { it.copy(enableIpv6 = v) } }
            )

            Button(
                onClick = { controller.applySettingsAndReconnect() },
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
            ) {
                Text("Сохранить и применить")
            }
        }

        // --- 2a. Быстрый старт (1.10.56) ---
        AccordionWarpCard(
            title = "Быстрый старт",
            subtitle = "Короткое окно при первом запуске: что делает программа и какой пресет выбран.",
            initiallyExpanded = false
        ) {
            Text(
                "Окно показывается один раз после установки. Если вы закрыли его, не читая, " +
                    "его можно открыть снова — оно не меняет настройки без вашего выбора.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedButton(onClick = { controller.reopenWelcome() }, modifier = Modifier.fillMaxWidth()) {
                Text("Показать окно быстрого старта снова")
            }
        }

        // --- 2b. Ключ WARP вручную (1.10.75) ---
        // Для сети, где недоступны ни зеркала ключей, ни официальная регистрация: пользователь
        // приносит ключ с другой машины и подбор работает без обращений наружу.
        AccordionWarpCard(
            title = "Ключ WARP вручную",
            subtitle = if (s.manualWarpKey.isBlank()) "Не задан — ключи запрашиваются автоматически"
            else "Задан — используется, если зеркала недоступны",
            initiallyExpanded = false
        ) {
            Text(
                "Нужно, если сеть закрыта: не отвечают зеркала ключей и официальная регистрация. " +
                    "Вставьте ключ с другой машины — подойдёт JSON генератора, wg-конфиг " +
                    "(PrivateKey + PublicKey) или две строки base64: приватный ключ, затем публичный ключ сервера.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            var keyText by remember(s.manualWarpKey) { mutableStateOf(s.manualWarpKey) }
            OutlinedTextField(
                value = keyText,
                onValueChange = { keyText = it },
                label = { Text("Ключ WARP") },
                minLines = 2,
                maxLines = 6,
                modifier = Modifier.fillMaxWidth(),
                textStyle = MaterialTheme.typography.bodySmall
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { controller.saveManualWarpKey(keyText) },
                    enabled = keyText.isNotBlank(),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.VpnKey, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Сохранить и подобрать", style = MaterialTheme.typography.labelMedium)
                }
                OutlinedButton(
                    onClick = {
                        keyText = ""
                        controller.clearManualWarpKey()
                    },
                    enabled = s.manualWarpKey.isNotBlank() || keyText.isNotBlank()
                ) {
                    Text("Очистить", style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        // --- 2c. Диагностика сети (1.10.56) ---
        AccordionWarpCard(
            title = "Диагностика сети",
            subtitle = "Отличает «нет интернета вообще» от «провайдер режет WARP», плюс разведка периметра и живая проверка MASQUE/QUIC.",
            initiallyExpanded = false
        ) {
            Text(
                "Сначала проверяется обычный интернет (DNS, TCP, TLS, HTTPS до крупных сайтов), затем — " +
                    "доступность самих серверов WARP. Так видно, виноват провайдер или настройки.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { controller.runNetworkDiagnostics() },
                    enabled = !state.diagBusy,
                    modifier = Modifier.weight(1f)
                ) { Text("Проверить интернет") }
                OutlinedButton(
                    onClick = { controller.runWhitelistDiagnostics() },
                    enabled = !state.diagBusy,
                    modifier = Modifier.weight(1f)
                ) { Text("Проверить фильтрацию") }
            }
            // 1.10.84: разведка периметра и живая проверка MASQUE — перенос из линии 1.11.0.
            // Оба пункта только читают сеть: маршруты, DNS и туннель не меняются.
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { controller.runPerimeterDiagnostics() },
                    enabled = !state.diagBusy,
                    modifier = Modifier.weight(1f)
                ) { Text("Разведка периметра") }
                OutlinedButton(
                    onClick = { controller.runMasqueDiagnostics() },
                    enabled = !state.diagBusy,
                    modifier = Modifier.weight(1f)
                ) { Text("Проверить MASQUE") }
            }
            // 1.10.77: «приложение ест ~300 МБ» нужно разложить на heap / metaspace / нативные буферы,
            // а не гадать. Строка уходит в журнал вместе с потолком heap из сборки.
            OutlinedButton(
                onClick = { controller.logMemoryBreakdown(); controller.showBanner("Разбивка памяти добавлена в журнал") },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Показать расход памяти в журнале") }
            if (state.diagBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            if (state.diagStatus.isNotBlank()) {
                Text(
                    state.diagStatus,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium
                )
            }
            if (state.diagLines.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        Modifier.padding(10.dp).heightIn(max = 260.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        state.diagLines.forEach { line ->
                            Text(line, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
        }

        // --- 3. Оформление, дизайн и шрифты для ПК ---
        AccordionWarpCard(
            title = "Оформление и шрифты для ПК",
            subtitle = "4 стиля и анимации из WilyScout 1.10.51, ручной ввод масштаба 70–200% в реальном времени.",
            initiallyExpanded = true
        ) {

            Text("Стиль интерфейса", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                DesignStyle.entries.forEach { style ->
                    val selected = s.designStyle == style
                    FilterChip(
                        selected = selected,
                        onClick = { controller.updateSettings { it.copy(designStyle = style) } },
                        label = { Text(style.title, style = MaterialTheme.typography.labelSmall, maxLines = 1) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            Text(
                text = s.designStyle.subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (s.designStyle == DesignStyle.SOFT) {
                Text("Пастельный оттенок", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SoftTone.entries.forEach { tone ->
                        val selected = s.softTone == tone
                        Surface(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { controller.updateSettings { it.copy(softTone = tone) } },
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                            else warp.surfaceHigh.copy(alpha = 0.45f),
                            border = BorderStroke(
                                width = if (selected) 1.5.dp else 1.dp,
                                color = if (selected) Color(tone.deepHex) else warp.cardStroke
                            )
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(16.dp)
                                        .clip(CircleShape)
                                        .background(
                                            Brush.linearGradient(
                                                listOf(Color(tone.pastelHex), Color(tone.partnerHex))
                                            )
                                        )
                                )
                                Text(tone.title, style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            } else if (s.designStyle == DesignStyle.GLASS) {
                Text("Неоновое сочетание", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    GlassTone.entries.forEach { tone ->
                        val selected = s.glassTone == tone
                        Surface(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { controller.updateSettings { it.copy(glassTone = tone) } },
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                            else warp.surfaceHigh.copy(alpha = 0.45f),
                            border = BorderStroke(
                                width = if (selected) 1.5.dp else 1.dp,
                                color = if (selected) Color(tone.neonAHex) else warp.cardStroke
                            )
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(16.dp)
                                        .clip(CircleShape)
                                        .background(
                                            Brush.linearGradient(
                                                listOf(Color(tone.neonAHex), Color(tone.neonBHex))
                                            )
                                        )
                                )
                                Text(tone.title, style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))

            Text("Тема оформления", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ThemeMode.entries.forEach { mode ->
                    FilterChip(
                        selected = s.theme == mode,
                        onClick = { controller.updateSettings { it.copy(theme = mode) } },
                        label = { Text(mode.title, style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        "Масштаб шрифта и интерфейса",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        "Нажмите на процент и введите число 70–200 (меняется сразу) · Ctrl + / - / 0",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                InlinePercentScaleControl(
                    scale = s.uiScale,
                    onScaleChange = { controller.setUiScale(it) }
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(0.80f to "80%", 1.00f to "100%", 1.25f to "125%", 1.50f to "150%", 1.75f to "175%").forEach { (sc, label) ->
                    val selected = kotlin.math.abs(s.uiScale - sc) < 0.015f
                    FilterChip(
                        selected = selected,
                        onClick = { controller.setUiScale(sc) },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // --- 3b. Система, трей и расписание ---
        val isLinux = dev.warpscout.desktop.tunnel.WindowsAutostart.isLinux()
        AccordionWarpCard(
            title = if (isLinux) "Приложение и Linux" else "Приложение и Windows",
            initiallyExpanded = false
        ) {

            SettingSwitchRow(
                title = if (isLinux) "Запускать вместе с Linux" else "Запускать вместе с Windows",
                subtitle = "Сразу сворачивается в системный трей",
                checked = s.autostartWindows,
                onCheckedChange = { v -> controller.updateSettings { it.copy(autostartWindows = v) } }
            )
            SettingSwitchRow(
                title = "Подключаться автоматически при запуске",
                subtitle = "Поднимает последний рабочий конфиг без нажатия кнопки",
                checked = s.autoConnectOnStart,
                onCheckedChange = { v -> controller.updateSettings { it.copy(autoConnectOnStart = v) } }
            )
            SettingSwitchRow(
                title = "Сворачивать в трей при закрытии окна",
                subtitle = "Туннель остаётся работать в фоне, управление через иконку в трее",
                checked = s.minimizeToTrayOnClose,
                onCheckedChange = { v -> controller.updateSettings { it.copy(minimizeToTrayOnClose = v) } }
            )
            SettingSwitchRow(
                title = "Меньше движения (лёгкий режим)",
                subtitle = "Без вращения кольца и бегущей линии маршрута — ровные кадры на слабых ПК и встроенной графике",
                checked = s.reduceMotion,
                onCheckedChange = { v -> controller.updateSettings { it.copy(reduceMotion = v) } }
            )
            SettingSwitchRow(
                title = "Отключать туннель при выходе",
                subtitle = "Останавливает службу AmneziaWG при нажатии «Выход» в трее",
                checked = s.disconnectOnExit,
                onCheckedChange = { v -> controller.updateSettings { it.copy(disconnectOnExit = v) } }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))
            Text("Фоновый подбор по расписанию", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(0 to "Выкл", 6 to "6 ч", 12 to "12 ч", 24 to "24 ч").forEach { (hours, label) ->
                    FilterChip(
                        selected = s.autoScheduleHours == hours,
                        onClick = { controller.updateSettings { it.copy(autoScheduleHours = hours) } },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            if (s.autoScheduleHours > 0) {
                SettingSwitchRow(
                    title = "Автоматически переключаться после фонового подбора",
                    subtitle = "Если выключено — только обновляет список Топ-3",
                    checked = s.autoApplyScheduled,
                    onCheckedChange = { v -> controller.updateSettings { it.copy(autoApplyScheduled = v) } }
                )
            }
        }

        // --- 4. Экспорт / Импорт конфигов ---
        AccordionWarpCard(
            title = "Экспорт и импорт конфигов",
            subtitle = "Перенос подобранной конфигурации в AmneziaWG, WireGuard или Clash.",
            initiallyExpanded = false
        ) {

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ConfTarget.entries.forEach { tgt ->
                    FilterChip(
                        selected = s.exportTarget == tgt,
                        onClick = { controller.updateSettings { it.copy(exportTarget = tgt) } },
                        label = {
                            Text(
                                when (tgt) {
                                    ConfTarget.AMNEZIA -> "AWG"
                                    ConfTarget.WIREGUARD -> "WG"
                                    ConfTarget.CLASH -> "Clash"
                                    ConfTarget.ROUTES -> "Routes"
                                },
                                style = MaterialTheme.typography.labelSmall
                            )
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = {
                        val txt = controller.renderExportText(s.exportTarget)
                        if (txt == null) {
                            controller.showBanner("Конфигурации ещё нет — сначала выполните подбор", isError = true)
                        } else {
                            DesktopPlatform.copyToClipboard(txt)
                            controller.showBanner("Конфиг (${s.exportTarget.title}) скопирован в буфер обмена")
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Копировать", style = MaterialTheme.typography.labelMedium)
                }

                OutlinedButton(
                    onClick = {
                        val txt = controller.renderExportText(s.exportTarget)
                        if (txt == null) {
                            controller.showBanner("Конфигурации ещё нет — сначала выполните подбор", isError = true)
                            return@OutlinedButton
                        }
                        val parsed = state.activeConfText?.let { WgConf.toWarpConfig("WarpScout", it) }
                        val defaultName = parsed?.let { ConfigExport.filename(it, s.exportTarget) }
                            ?: "warpscout.${s.exportTarget.extension}"
                        DesktopPlatform.chooseSaveFile("Сохранить конфигурацию", defaultName)?.let { file ->
                            runCatching { file.writeText(txt, Charsets.UTF_8) }
                                .onSuccess { controller.showBanner("Сохранено: ${file.name}") }
                                .onFailure { controller.showBanner("Ошибка записи: ${it.message}", isError = true) }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Сохранить", style = MaterialTheme.typography.labelMedium)
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        DesktopPlatform.chooseOpenFile("Импортировать .conf файл")?.let { file ->
                            runCatching { file.readText(Charsets.UTF_8) }
                                .onSuccess { controller.importConfigText(it) }
                                .onFailure { controller.showBanner("Не удалось прочитать файл: ${it.message}", isError = true) }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Импорт файла", style = MaterialTheme.typography.labelMedium)
                }
                OutlinedButton(
                    onClick = { showImportDialog = true },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.EditNote, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Вставить текст", style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        // --- 5. Резервная копия ---
        AccordionWarpCard(
            title = "Резервная копия и файлы",
            subtitle = "Сохраняет настройки, Топ-3, активный конфиг и ключи в один JSON-файл.",
            initiallyExpanded = false
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        DesktopPlatform.chooseSaveFile("Сохранить резервную копию", "warpscout-backup.json")?.let {
                            controller.saveBackup(it)
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Backup, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Сохранить бекап", style = MaterialTheme.typography.labelMedium)
                }
                OutlinedButton(
                    onClick = {
                        DesktopPlatform.chooseOpenFile("Восстановить резервную копию")?.let {
                            controller.restoreBackup(it)
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Восстановить", style = MaterialTheme.typography.labelMedium)
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { DesktopPlatform.openFolder(controller.store.paths.root) }) {
                    Icon(Icons.Rounded.Folder, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Открыть папку данных", style = MaterialTheme.typography.labelSmall)
                }
                if (state.shortlist.isNotEmpty()) {
                    TextButton(onClick = { controller.clearShortlist() }) {
                        Text("Очистить Топ-3", style = MaterialTheme.typography.labelSmall, color = warp.error)
                    }
                }
            }
        }

        // --- 6. Сброс всего (1.10.72) ---
        // Раньше, чтобы вернуть приложение в рабочее состояние после экспериментов, приходилось по
        // одному выключать второй выход, стирать свои сайты, менять маршруты и тему — и легко было
        // забыть что-то одно, а потом искать, почему «опять не работает».
        WarpCard(borderColor = warp.error.copy(alpha = 0.45f)) {
            SectionHeader(
                title = "Сброс к настройкам по умолчанию",
                subtitle = "Настройки, выходы, списки и свои сайты — как после установки."
            )
            Text(
                "Журналы, скачанные списки allow-domains и резервные копии не удаляются.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedButton(
                onClick = { showResetDialog = true },
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, warp.error.copy(alpha = 0.6f)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = warp.error)
            ) {
                Icon(Icons.Rounded.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Сбросить всё", style = MaterialTheme.typography.labelMedium)
            }
        }
    }

    if (showResetDialog) {
        AlertDialog(
            onDismissRequest = { showResetDialog = false },
            icon = { Icon(Icons.Rounded.RestartAlt, contentDescription = null, tint = warp.error) },
            title = { Text("Сбросить всё к настройкам по умолчанию?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Вернётся как после установки:", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                    Text(
                        "• пресет «Обход РФ» и маршруты;\n" +
                            "• второй выход: выключен, .conf и выбранные категории стёрты;\n" +
                            "• свои сайты и встроенный список трекеров;\n" +
                            "• выбранные списки категорий;\n" +
                            "• тема, оформление, размер интерфейса, трей, автозапуск, расписание;\n" +
                            "• DNS, MTU, keepalive, IPv6, ByeDPI и прочее;\n" +
                            "• Топ-3 и активный конфиг.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "Не удаляются: журналы, скачанные списки и резервные копии. Туннель будет выключен.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        controller.resetToDefaults()
                        showResetDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = warp.error, contentColor = Color.White)
                ) { Text("Сбросить всё") }
            },
            dismissButton = {
                TextButton(onClick = { showResetDialog = false }) { Text("Отмена") }
            }
        )
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("Импорт конфига WireGuard / AmneziaWG") },
            text = {
                OutlinedTextField(
                    value = importText,
                    onValueChange = { importText = it },
                    placeholder = { Text("Вставьте содержимое [Interface] ... [Peer] ...") },
                    modifier = Modifier.fillMaxWidth().height(180.dp),
                    textStyle = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                Button(onClick = {
                    if (controller.importConfigText(importText)) {
                        importText = ""
                        showImportDialog = false
                    }
                }) { Text("Импортировать") }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) { Text("Отмена") }
            }
        )
    }
}

@Composable
private fun AccordionWarpCard(
    title: String,
    subtitle: String? = null,
    initiallyExpanded: Boolean = true,
    content: @Composable ColumnScope.() -> Unit
) {
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val arrowDeg by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = tween(durationMillis = 200),
        label = "accordionArrow"
    )
    WarpCard {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .clickable { expanded = !expanded }
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Box(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                SectionHeader(title = title, subtitle = subtitle)
            }
            Icon(
                imageVector = Icons.Rounded.ExpandMore,
                contentDescription = if (expanded) "Свернуть" else "Развернуть",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .size(22.dp)
                    .rotate(arrowDeg)
            )
        }
        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(animationSpec = tween(220)) + fadeIn(animationSpec = tween(180)),
            exit = shrinkVertically(animationSpec = tween(200)) + fadeOut(animationSpec = tween(150))
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                content = content
            )
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
