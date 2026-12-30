package dev.warpscout.desktop.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.ListSide
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.storage.RouteMode
import dev.warpscout.desktop.tunnel.OwnSitesCatalog
import dev.warpscout.desktop.tunnel.ProtonVpnHelper
import dev.warpscout.desktop.tunnel.SecondExitCatalog

/**
 * Вкладка «Маршруты»:
 *  • наглядная сводка «Напрямую / Через WARP / Через 2-й выход»;
 *  • выбор списков для WARP (и «Держим напрямую») — кнопками-чипами как в мобильном WilyScout;
 *  • быстрое добавление ProtonVPN (WireGuard .conf);
 *  • выбор списков для Второго выхода такими же кнопками-чипами + переключатель «через WARP (Double-Hop)».
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RoutesScreen(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val s = state.settings
    val clipboard = LocalClipboardManager.current

    val parsedSecond = remember(s.secondExitConf) {
        if (s.secondExitConf.isBlank()) null else ProtonVpnHelper.inspectConf(s.secondExitConf)
    }
    val secondAllForeign = SecondExitCatalog.ALL_FOREIGN_ID in s.secondExitListIds
    val secondSelectedSet = remember(s.secondExitListIds) { s.secondExitListIds.toSet() }
    var showOwnSites by remember { mutableStateOf(false) }
    if (showOwnSites) {
        OwnSitesDialog(state = state, controller = controller) { showOwnSites = false }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // --- 0. Краткая карта: что куда идёт сейчас ---
        WarpCard {
            Text("Распределение трафика", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)

            val directDesc = when (s.routeMode) {
                RouteMode.PRESET -> "Российские сайты (Яндекс, банки, Госуслуги, Авито…) и локальная сеть"
                RouteMode.ALL -> "Только локальная сеть"
                RouteMode.LISTS -> {
                    val directTitles = s.selectedDirectListIds.mapNotNull { AllowLists.byId[it]?.title }
                    if (directTitles.isEmpty()) "Всё, кроме выбранных списков"
                    else "Всё вне списков + ${directTitles.joinToString(", ")}"
                }
                RouteMode.MANUAL -> "Всё, кроме указанных CIDR"
            }

            val warpDesc = when {
                s.secondExitEnabled && secondAllForeign ->
                    "Транспорт (обход ТСПУ для 2-го выхода)"
                s.routeMode == RouteMode.PRESET -> "Весь зарубежный трафик" +
                    if (s.secondExitEnabled) " (кроме списков 2-го выхода)" else ""
                s.routeMode == RouteMode.ALL -> "Весь трафик" +
                    if (s.secondExitEnabled) " (кроме списков 2-го выхода)" else ""
                s.routeMode == RouteMode.LISTS -> {
                    val warpIds = if (s.secondExitEnabled) s.selectedBlockListIds.filterNot { it in secondSelectedSet }
                    else s.selectedBlockListIds
                    val names = warpIds.mapNotNull { AllowLists.byId[it]?.title }
                    if (names.isEmpty()) "Списки не выбраны" else names.joinToString(", ")
                }
                else -> "Подсети из ручного поля AllowedIPs"
            }

            val secondDesc = when {
                !s.secondExitEnabled -> "Выключен"
                secondAllForeign -> "Весь зарубежный трафик"
                else -> {
                    val names = s.secondExitListIds.mapNotNull { SecondExitCatalog.byId[it]?.title }
                    val customCount = SecondExitCatalog.parseCustomSites(s.secondExitDomains).let { it.hosts.size + it.prefixes.size }
                    buildList {
                        addAll(names)
                        if (customCount > 0) add("свои сайты ($customCount)")
                    }.ifEmpty { listOf("списки не выбраны") }.joinToString(", ")
                }
            }

            RouteSummaryLine(dotColor = MaterialTheme.colorScheme.onSurfaceVariant, label = "Напрямую:", value = directDesc)
            RouteSummaryLine(dotColor = warp.accentOrange, label = "Через WARP:", value = warpDesc)
            RouteSummaryLine(
                dotColor = if (s.secondExitEnabled) warp.ok else MaterialTheme.colorScheme.outline,
                label = if (parsedSecond != null && s.secondExitEnabled) "2-й выход (${parsedSecond.serverLabel}):" else "2-й выход:",
                value = secondDesc
            )

            // Свои сайты: отдельная строка и вход в окно. Раньше домены дописывались в одну строку
            // внутри «Второго выхода», и было непонятно, куда уедет сайт (1.10.69).
            val ownTunnelCount = OwnSitesCatalog.tokens(s.ownSitesTunnel).size
            val ownNote = buildList {
                if (ownTunnelCount > 0) add("через WARP: $ownTunnelCount")
                if (s.ownSitesTrackers && ownTunnelCount == 0) add("трекеры РФ — через WARP")
            }.joinToString(" · ")
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(Modifier.weight(1f)) {
                    Text("Свои сайты", style = MaterialTheme.typography.labelLarge)
                    Text(
                        if (ownNote.isNotBlank()) ownNote else "не заданы — работают только списки",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                OutlinedButton(onClick = { showOwnSites = true }) {
                    Icon(Icons.Rounded.Edit, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Открыть окно", style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        // --- 1. Через WARP (основной туннель) ---
        WarpCard {
            SectionHeader(
                title = "Через WARP (основной туннель)",
                subtitle = "Что пускать через основной туннель WARP. Списки, отмеченные во «Втором выходе», автоматически переходят туда."
            )

            RouteMode.entries.forEach { mode ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = s.routeMode == mode,
                        onClick = { controller.updateSettings { it.copy(routeMode = mode) } }
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(mode.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(mode.subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            if (s.routeMode == RouteMode.PRESET) {
                Text(
                    "Компактный пресет обхода РФ (~900 маршрутов, без нагрузки на службы Windows): Яндекс, VK, банки (Сбер, Т-Банк, Альфа, ВТБ), Госуслуги, Ozon, Wildberries, Авито и локальная сеть идут напрямую. Всё зарубежное — через туннель.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (s.routeMode == RouteMode.LISTS) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))
                Text(
                    "Отправляем через WARP (allow-domains, «заблокировано в РФ»):",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )

                val blockLists = AllowLists.bySide(ListSide.BLOCK)
                    .filterNot { it.id in AllowLists.HIDDEN_UI_IDS || it.id == AllowLists.ALL_BLOCKED_ID }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    blockLists.chunked(2).forEach { rowItems ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            rowItems.forEach { list ->
                                val selected = list.id in s.selectedBlockListIds
                                val overriddenBySecond = s.secondExitEnabled && (secondAllForeign || list.id in secondSelectedSet)
                                FilterChip(
                                    selected = selected,
                                    onClick = {
                                        controller.updateSettings { cur ->
                                            val next = if (selected) cur.selectedBlockListIds - list.id else cur.selectedBlockListIds + list.id
                                            cur.copy(selectedBlockListIds = next)
                                        }
                                    },
                                    leadingIcon = if (selected) {
                                        { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(14.dp)) }
                                    } else null,
                                    label = {
                                        Text(
                                            text = if (overriddenBySecond && selected) "${list.title} → 2-й" else list.title,
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            if (rowItems.size == 1) Spacer(Modifier.weight(1f))
                        }
                    }
                }

                Spacer(Modifier.height(2.dp))
                Text(
                    "Держим напрямую (через WARP портится):",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )
                val directLists = AllowLists.bySide(ListSide.DIRECT)
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    directLists.forEach { list ->
                        val selected = list.id in s.selectedDirectListIds
                        FilterChip(
                            selected = selected,
                            onClick = {
                                controller.updateSettings { cur ->
                                    val next = if (selected) cur.selectedDirectListIds - list.id else cur.selectedDirectListIds + list.id
                                    cur.copy(selectedDirectListIds = next)
                                }
                            },
                            leadingIcon = if (selected) {
                                { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(14.dp)) }
                            } else null,
                            label = { Text(list.title, style = MaterialTheme.typography.labelSmall, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { controller.buildAllowListRoutes(reconnectIfUp = true) },
                        enabled = !state.listsBusy,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
                    ) {
                        if (state.listsBusy) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = Color.White)
                        } else {
                            Icon(Icons.Rounded.Build, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(5.dp))
                        Text("Собрать маршруты WARP и применить", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = { controller.refreshAllowLists() },
                        enabled = !state.listsBusy
                    ) {
                        Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                    }
                }

                if (state.listsStatus.isNotBlank()) {
                    Text(state.listsStatus, style = MaterialTheme.typography.labelSmall, color = warp.accentOrange)
                }
                val builtCount = SplitRoutes.prefixesOf(s.builtAllowedIps).size
                Text(
                    if (builtCount > 0) "Собрано подсетей WARP: $builtCount (включая сети YouTube и GitHub)"
                    else "Маршруты ещё не собраны — нажмите «Собрать маршруты WARP и применить» (списки скачаются автоматически).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (s.routeMode == RouteMode.MANUAL) {
                OutlinedTextField(
                    value = s.manualAllowedIps,
                    onValueChange = { v -> controller.updateSettings { it.copy(manualAllowedIps = v) } },
                    label = { Text("AllowedIPs (CIDR через запятую)") },
                    placeholder = { Text("0.0.0.0/0, ::/0") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                    textStyle = MaterialTheme.typography.bodySmall
                )
            }

            if (s.routeMode != RouteMode.LISTS) {
                Button(
                    onClick = { controller.applySettingsAndReconnect() },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
                ) {
                    Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Сохранить и применить маршруты")
                }
            }
        }

        // --- 2. Быстрое добавление ProtonVPN (WireGuard .conf) ---
        WarpCard {
            SectionHeader(
                title = "ProtonVPN (WireGuard)",
                subtitle = "Бесплатные и платные .conf из кабинета ProtonVPN — добавляется в 1 клик как 2-й выход поверх WARP (обход ТСПУ)."
            )

            OutlinedButton(
                onClick = { DesktopPlatform.openUrl(ProtonVpnHelper.PROTON_WG_DOWNLOADS_URL) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Открыть страницу WireGuard-конфигов ProtonVPN", style = MaterialTheme.typography.labelMedium)
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        val file = DesktopPlatform.chooseOpenFile("Выберите файл ProtonVPN (.conf)")
                        if (file != null && file.isFile) {
                            runCatching { file.readText(Charsets.UTF_8) }
                                .onSuccess { controller.importSecondExitConf(it, preset = null, applyNow = true) }
                                .onFailure { controller.showBanner("Не удалось прочитать файл: ${it.message}", isError = true) }
                        }
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
                ) {
                    Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Как 2-й выход", style = MaterialTheme.typography.labelMedium)
                }

                FilledTonalButton(
                    onClick = {
                        val file = DesktopPlatform.chooseOpenFile("Выберите файл ProtonVPN (.conf)")
                        if (file != null && file.isFile) {
                            runCatching { file.readText(Charsets.UTF_8) }
                                .onSuccess { controller.importConfigText(it, connectNow = true) }
                                .onFailure { controller.showBanner("Не удалось прочитать файл: ${it.message}", isError = true) }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.VpnKey, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Вместо WARP", style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        // --- 3. Через Второй выход (свой регион / ProtonVPN) ---
        WarpCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Через Второй выход (ProtonVPN / свой регион)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Выберите кнопками, какие списки сайтов отправлять через второй сервер — всё остальное останется в WARP.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = s.secondExitEnabled,
                    onCheckedChange = { v -> controller.updateSettings { it.copy(secondExitEnabled = v) } }
                )
            }

            if (s.secondExitEnabled) {
                // Живой статус подключения Второго выхода
                if (state.tunnel.isUp) {
                    val active = state.tunnel.secondExitActive
                    val badgeColor = if (active) warp.ok else warp.warn
                    val liveText = when {
                        active && state.tunnel.secondExitViaWarp ->
                            "● Активен через WARP (Double-Hop · обход ТСПУ): ${state.tunnel.secondExitServer}"
                        active ->
                            "● Активен напрямую: ${state.tunnel.secondExitServer}"
                        state.tunnel.secondExitError.isNotBlank() ->
                            "⚠ Второй выход не поднялся — трафик идёт через WARP. ${state.tunnel.secondExitError}"
                        else ->
                            "⚠ Второй выход ещё не применён — нажмите «Собрать адреса и применить»"
                    }
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = badgeColor.copy(alpha = 0.13f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Text(
                                text = liveText,
                                style = MaterialTheme.typography.labelSmall,
                                color = badgeColor
                            )
                            if (active && state.tunnel.secondExitCheckText.isNotBlank()) {
                                val checkColor = when (state.tunnel.secondExitCheckOk) {
                                    true -> warp.ok
                                    false -> warp.warn
                                    null -> MaterialTheme.colorScheme.onSurfaceVariant
                                }
                                val prefix = when (state.tunnel.secondExitCheckOk) {
                                    true -> "✓ "
                                    false -> "⚠ "
                                    null -> "… "
                                }
                                Text(
                                    text = prefix + state.tunnel.secondExitCheckText,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = checkColor
                                )
                            }
                        }
                    }
                }

                // Переключатель «Подключаться через WARP» (1-в-1 с мобильным WilyScout)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text("Подключаться ко 2-му выходу через WARP", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                        Text(
                            "Провайдер (ТСПУ) видит только WARP и не режет WireGuard UDP 51820 — надёжнее в России.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = s.secondExitViaWarp,
                        onCheckedChange = { v -> controller.updateSettings { it.copy(secondExitViaWarp = v) } }
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))

                // Кнопки-переключатели списков для Второго выхода (как у WARP и в мобильном приложении!)
                Text(
                    "Какие списки отправлять через 2-й выход:",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )

                FilterChip(
                    selected = secondAllForeign,
                    onClick = { controller.toggleSecondExitList(SecondExitCatalog.ALL_FOREIGN_ID) },
                    leadingIcon = if (secondAllForeign) {
                        { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(15.dp)) }
                    } else {
                        { Icon(Icons.Rounded.Public, contentDescription = null, modifier = Modifier.size(15.dp)) }
                    },
                    label = {
                        Text(
                            "Весь зарубежный трафик (при «Обходе РФ» российские сайты напрямую)",
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 2
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    SecondExitCatalog.CATEGORIES.chunked(2).forEach { rowItems ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            rowItems.forEach { cat ->
                                val selected = !secondAllForeign && (cat.id in secondSelectedSet)
                                FilterChip(
                                    selected = selected,
                                    onClick = { controller.toggleSecondExitList(cat.id) },
                                    leadingIcon = if (selected) {
                                        { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(14.dp)) }
                                    } else null,
                                    label = {
                                        Text(
                                            text = cat.title,
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            if (rowItems.size == 1) Spacer(Modifier.weight(1f))
                        }
                    }
                }

                if (!secondAllForeign) {
                    // Домены второго выхода теперь живут в окне «Свои сайты»: так видно, что именно
                    // добавлено, и можно убрать запись одной кнопкой, а не правкой строки.
                    val ownSecond = OwnSitesCatalog.tokens(s.secondExitDomains)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            if (ownSecond.isEmpty()) "Свои сайты и подсети для 2-го выхода — в окне «Свои сайты»"
                            else "Свои сайты для 2-го выхода: ${ownSecond.take(3).joinToString(", ")}" +
                                (if (ownSecond.size > 3) " и ещё ${ownSecond.size - 3}" else ""),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { showOwnSites = true }) {
                            Icon(Icons.Rounded.Edit, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Свои сайты", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { controller.buildSecondExitRoutes(reconnectIfUp = true) },
                        enabled = !state.secondExitBusy,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White)
                    ) {
                        if (state.secondExitBusy) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = Color.White)
                        } else {
                            Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (secondAllForeign) "Применить (весь зарубежный)" else "Собрать адреса и применить",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                    if (state.tunnel.isUp && state.tunnel.secondExitActive) {
                        OutlinedButton(
                            onClick = { controller.checkSecondExitNow() },
                            enabled = !state.secondExitBusy
                        ) {
                            Icon(Icons.Rounded.Verified, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Проверить", style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }

                if (state.secondExitStatus.isNotBlank()) {
                    Text(state.secondExitStatus, style = MaterialTheme.typography.labelSmall, color = warp.accentOrange)
                }

                val cidrCount = SplitRoutes.prefixesOf(s.secondExitCidrs).size
                val cidrsAllForeign = SplitRoutes.prefixesOf(s.secondExitCidrs).any { it == "0.0.0.0/0" }
                Text(
                    when {
                        cidrsAllForeign -> "В таблице 2-го выхода: весь зарубежный трафик (0.0.0.0/0, без петли и с сохранением «Обхода РФ»)."
                        cidrCount > 0 -> "В таблице 2-го выхода: $cidrCount подсетей/адресов."
                        else -> "Адреса ещё не собраны — отметьте нужные кнопки выше и нажмите «Собрать адреса и применить»."
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))

                // --- Встроенное получение ключа ProtonVPN (без аккаунта или вход с SRP+2FA) ---
                var showProtonLogin by remember { mutableStateOf(false) }
                var protonUser by remember { mutableStateOf("") }
                var protonPass by remember { mutableStateOf("") }
                var proton2fa by remember { mutableStateOf("") }

                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = warp.surfaceHigh.copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(Icons.Rounded.VpnKey, contentDescription = null, tint = warp.blue, modifier = Modifier.size(16.dp))
                                Text(
                                    "Ключ ProtonVPN (встроенный генератор)",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf("NL" to "🇳🇱 NL", "US" to "🇺🇸 US", "JP" to "🇯🇵 JP", "RO" to "🇷🇴 RO", "PL" to "🇵🇱 PL").forEach { (code, label) ->
                                FilterChip(
                                    selected = s.protonCountry.equals(code, ignoreCase = true),
                                    onClick = { controller.updateSettings { it.copy(protonCountry = code) } },
                                    label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { controller.fetchProtonKeyWithoutAccount(s.protonCountry) },
                                enabled = !state.protonBusy,
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = warp.blue, contentColor = Color.White),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
                            ) {
                                if (state.protonBusy && !showProtonLogin) {
                                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = Color.White)
                                } else {
                                    Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(16.dp))
                                }
                                Spacer(Modifier.width(5.dp))
                                Text("Получить ключ без аккаунта", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = { showProtonLogin = !showProtonLogin },
                                enabled = !state.protonBusy,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
                            ) {
                                Text(if (showProtonLogin) "Скрыть вход" else "Свой аккаунт", style = MaterialTheme.typography.labelSmall)
                            }
                        }

                        if (showProtonLogin || state.protonNeedsTwoFactor) {
                            OutlinedTextField(
                                value = protonUser,
                                onValueChange = { protonUser = it },
                                label = { Text("Логин / Email Proton") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                textStyle = MaterialTheme.typography.bodySmall
                            )
                            OutlinedTextField(
                                value = protonPass,
                                onValueChange = { protonPass = it },
                                label = { Text("Пароль Proton") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                                textStyle = MaterialTheme.typography.bodySmall
                            )
                            if (state.protonNeedsTwoFactor) {
                                OutlinedTextField(
                                    value = proton2fa,
                                    onValueChange = { proton2fa = it.filter { ch -> ch.isDigit() } },
                                    label = { Text("6-значный код 2FA (TOTP)") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    textStyle = MaterialTheme.typography.bodySmall
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilledTonalButton(
                                    onClick = {
                                        controller.loginProtonAndFetchKey(
                                            username = protonUser.trim(),
                                            password = protonPass,
                                            twoFactorCode = if (state.protonNeedsTwoFactor) proton2fa.trim() else null,
                                            preferCountry = s.protonCountry
                                        )
                                    },
                                    enabled = !state.protonBusy,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    if (state.protonBusy) {
                                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                                        Spacer(Modifier.width(6.dp))
                                    }
                                    Text(
                                        if (state.protonNeedsTwoFactor) "Подтвердить 2FA и получить ключ" else "Войти и выпустить ключ",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                                if (state.protonNeedsTwoFactor) {
                                    TextButton(onClick = {
                                        proton2fa = ""
                                        controller.cancelProtonTwoFactor()
                                    }) {
                                        Text("Отмена", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }

                        if (state.protonStatus.isNotBlank()) {
                            Text(
                                text = state.protonStatus,
                                style = MaterialTheme.typography.labelSmall,
                                color = warp.blue
                            )
                        }
                    }
                }

                // Конфиг второго сервера (.conf или Amnezia vpn://)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val file = DesktopPlatform.chooseOpenFile("Выберите .conf или ключ Amnezia")
                            if (file != null && file.isFile) {
                                runCatching { file.readText(Charsets.UTF_8) }
                                    .onSuccess { controller.importSecondExitConf(it) }
                                    .onFailure { controller.showBanner("Не удалось прочитать файл: ${it.message}", isError = true) }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Загрузить .conf", style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = {
                            val txt = clipboard.getText()?.text.orEmpty()
                            if (txt.isBlank()) {
                                controller.showBanner("Буфер обмена пуст", isError = true)
                            } else {
                                controller.importSecondExitConf(txt)
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Вставить .conf / vpn://", style = MaterialTheme.typography.labelSmall)
                    }
                }

                if (parsedSecond != null) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = warp.surfaceHigh.copy(alpha = 0.7f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = (if (parsedSecond.isProton) "✓ ProtonVPN · ${parsedSecond.serverLabel}" else "✓ WireGuard / AWG") +
                                " · ${parsedSecond.endpoint} · IP ${parsedSecond.clientIpv4}" +
                                s.secondExitConfName.takeIf { it.isNotBlank() }?.let { " · «$it»" }.orEmpty(),
                            style = MaterialTheme.typography.labelSmall,
                            color = warp.ok,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                }

                // Свои конфиги (1.10.80): список сохранённых профилей с переключением одним нажатием.
                OwnConfigsList(state = state, controller = controller)

                // Свои выходы (1.10.81): разным спискам — разные серверы.
                OwnExitsSection(state = state, controller = controller)

                OutlinedTextField(
                    value = s.secondExitConf,
                    onValueChange = { v -> controller.updateSettings { it.copy(secondExitConf = v) } },
                    label = { Text("Конфиг 2-го сервера (.conf или ключ Amnezia vpn://…)") },
                    placeholder = { Text("[Interface]\nPrivateKey = ...\n...\nили вставьте ключ Amnezia: vpn://...") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3,
                    maxLines = 6,
                    textStyle = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun RouteSummaryLine(dotColor: Color, label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Text("●", style = MaterialTheme.typography.labelSmall, color = dotColor)
        Text(label, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
        Text(
            value,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f)
        )
    }
}

/**
 * «Свои конфиги» (1.10.80) — как список профилей в Android-черновике, только для Второго выхода.
 *
 * Зачем: раньше на один Второй выход был ровно один конфиг, и чтобы вернуться к прошлому серверу,
 * нужно было снова найти файл. Здесь профили сохраняются, переключаются одним нажатием (сразу
 * применяются, если туннель поднят), переименовываются и удаляются. Активный профиль помечен.
 */
@Composable
private fun OwnConfigsList(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val s = state.settings
    val clipboard = LocalClipboardManager.current
    var renameId by remember { mutableStateOf<String?>(null) }
    var renameText by remember { mutableStateOf("") }
    val activeId = remember(s.ownConfigs, s.secondExitConf) { controller.ownConfigIdForCurrentSecondExit(s) }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                "Свои конфиги",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f)
            )
            if (s.secondExitConf.isNotBlank() && activeId == null) {
                TextButton(onClick = { controller.saveCurrentSecondExitConf() }) {
                    Text("Сохранить текущий", style = MaterialTheme.typography.labelSmall)
                }
            }
        }

        if (s.ownConfigs.isEmpty()) {
            Text(
                "Пока пусто. Загрузите .conf или ключ Amnezia выше — профиль сохранится здесь, и между " +
                    "серверами можно будет переключаться одним нажатием.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            s.ownConfigs.sortedByDescending { it.lastUsedAtMs }.forEach { entry ->
                val isActive = entry.id == activeId
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = if (isActive) warp.blue.copy(alpha = 0.14f) else warp.surfaceHigh.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = (if (isActive) "✓ " else "") + entry.name,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (isActive) FontWeight.SemiBold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = endpointOf(entry.conf) ?: "конфиг сохранён",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (!isActive) {
                            TextButton(onClick = { controller.activateOwnConfig(entry.id) }) {
                                Text("Включить", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                        TextButton(onClick = {
                            renameId = entry.id
                            renameText = entry.name
                        }) {
                            Text("…", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        val txt = clipboard.getText()?.text.orEmpty()
                        if (txt.isBlank()) {
                            controller.showBanner("Буфер обмена пуст", isError = true)
                        } else {
                            controller.saveOwnConfig(txt)
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.BookmarkAdd, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Сохранить из буфера", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }

    val editing = renameId?.let { id -> s.ownConfigs.firstOrNull { it.id == id } }
    if (editing != null) {
        AlertDialog(
            onDismissRequest = { renameId = null },
            title = { Text("Профиль «${editing.name}»") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = renameText,
                        onValueChange = { renameText = it },
                        label = { Text("Название") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        "Удаление убирает профиль только из списка: если он сейчас во Втором выходе, " +
                            "конфиг продолжит работать, пока вы не выберете другой.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    controller.renameOwnConfig(editing.id, renameText)
                    renameId = null
                }) { Text("Сохранить название") }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = {
                        controller.removeOwnConfig(editing.id)
                        renameId = null
                    }) { Text("Удалить", color = warp.error) }
                    TextButton(onClick = { renameId = null }) { Text("Закрыть") }
                }
            }
        )
    }
}

/** Endpoint из текста конфига — для подписи профиля. */
private fun endpointOf(conf: String): String? = runCatching {
    ProtonVpnHelper.inspectConf(conf)?.let { info ->
        if (info.isProton) "ProtonVPN · ${info.serverLabel}" else info.endpoint
    }
}.getOrNull()

/**
 * «Свои выходы» (1.10.81): разным спискам — разные страны.
 *
 * Раньше на все списки был один Второй выход, и сервисы видели одну страну. Здесь у каждого
 * выхода свой сервер и свой набор списков: Telegram — в одну страну, ChatGPT — в другую,
 * остальное — через WARP. Номер 1 — это прежний Второй выход, чтобы старые настройки не пропали.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OwnExitsSection(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val s = state.settings
    var expanded by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                "Свои выходы · разным спискам разные страны",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f)
            )
            if (s.exits.isNotEmpty()) {
                TextButton(onClick = { expanded = !expanded }) {
                    Text(if (expanded) "Свернуть" else "Показать (${s.exits.size})", style = MaterialTheme.typography.labelSmall)
                }
            }
        }

        if (s.exits.isEmpty()) {
            Text(
                "Пока один выход (Второй). Добавьте ещё — и у каждого будет свой сервер и свой список " +
                    "сайтов: например, Telegram в одну страну, ChatGPT в другую.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else if (expanded) {
            s.exits.sortedBy { it.index }.forEach { slot -> ExitCard(slot, state, controller, warp) }
        } else {
            Text(
                s.exits.sortedBy { it.index }.joinToString(" · ") { e ->
                    "№${e.index} ${e.name}" + if (e.cidrsCsv.isBlank()) " (нет адресов)" else ""
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }

        TextButton(onClick = { controller.addExit(); expanded = true }) {
            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(15.dp))
            Spacer(Modifier.width(5.dp))
            Text("Добавить свой выход", style = MaterialTheme.typography.labelSmall)
        }

        if (state.exitBuildText.isNotBlank()) {
            Text(state.exitBuildText, style = MaterialTheme.typography.labelSmall, color = warp.blue)
        }
        if (state.exitsStatus.isNotBlank()) {
            Text(state.exitsStatus, style = MaterialTheme.typography.labelSmall, color = warp.ok)
        }
        Text(
            "При пересечении списков побеждает верхний выход. Адрес самого сервера всегда идёт мимо " +
                "него — чтобы не было петли.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ExitCard(
    slot: dev.warpscout.desktop.tunnel.ExitSlot,
    state: DesktopUiState,
    controller: DesktopController,
    warp: WarpSemanticColors
) {
    var showConfig by remember(slot.index) { mutableStateOf(false) }
    var showLists by remember(slot.index) { mutableStateOf(false) }
    val building = state.exitBuildBusy == slot.index
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = warp.surfaceHigh.copy(alpha = 0.6f),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    "№${slot.index} · ${slot.name.ifBlank { "свой выход" }}",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                Switch(
                    checked = slot.enabled,
                    onCheckedChange = { on -> controller.updateExit(slot.index) { it.copy(enabled = on) } }
                )
            }
            Text(
                buildString {
                    append(
                        when {
                            slot.confText.isBlank() -> "сервер не выбран"
                            else -> endpointOf(slot.confText) ?: "сервер выбран"
                        }
                    )
                    append(" · ")
                    append(if (slot.cidrsCsv.isBlank()) "адреса не собраны" else "${slot.cidrsCsv.count { it == ',' } + 1} подсетей")
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            // Списки этого выхода: те же категории, что у Второго выхода.
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SecondExitCatalog.CATEGORIES.forEach { cat ->
                    val on = cat.id in slot.listIds
                    FilterChip(
                        selected = on,
                        onClick = {
                            controller.updateExit(slot.index) {
                                it.copy(listIds = if (on) it.listIds - cat.id else it.listIds + cat.id)
                            }
                        },
                        label = { Text(cat.title, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            if (showConfig) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = slot.confText,
                        onValueChange = { v -> controller.updateExit(slot.index) { it.copy(confText = v) } },
                        label = { Text("Конфиг сервера (.conf или vpn://…)", style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 3,
                        maxLines = 6,
                        textStyle = MaterialTheme.typography.bodySmall
                    )
                    if (state.settings.ownConfigs.isNotEmpty()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            state.settings.ownConfigs.forEach { cfg ->
                                AssistChip(
                                    onClick = { controller.assignOwnConfigToExit(slot.index, cfg.id) },
                                    label = { Text(cfg.name, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }
                }
            }

            if (showLists) {
                OutlinedTextField(
                    value = slot.customSites,
                    onValueChange = { v -> controller.updateExit(slot.index) { it.copy(customSites = v) } },
                    label = { Text("Свои домены и подсети для этого выхода", style = MaterialTheme.typography.labelSmall) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                    textStyle = MaterialTheme.typography.bodySmall
                )
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(onClick = { showConfig = !showConfig }) {
                    Text(if (showConfig) "Скрыть сервер" else "Сервер", style = MaterialTheme.typography.labelSmall)
                }
                TextButton(onClick = { showLists = !showLists }) {
                    Text(if (showLists) "Скрыть свои сайты" else "Свои сайты", style = MaterialTheme.typography.labelSmall)
                }
                TextButton(onClick = { controller.buildExitRoutes(slot.index) }, enabled = !building) {
                    if (building) {
                        CircularProgressIndicator(modifier = Modifier.size(12.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(5.dp))
                    }
                    Text("Собрать адреса", style = MaterialTheme.typography.labelSmall)
                }
                TextButton(onClick = { controller.removeExit(slot.index) }) {
                    Text("Удалить", style = MaterialTheme.typography.labelSmall, color = warp.error)
                }
            }
        }
    }
}
