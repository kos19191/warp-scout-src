package dev.warpscout.desktop.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.engine.Formatters
import dev.warpscout.desktop.storage.RouteMode
import dev.warpscout.desktop.storage.TunnelBackendMode
import dev.warpscout.desktop.storage.title
import dev.warpscout.desktop.tunnel.EngineLocator
import dev.warpscout.desktop.tunnel.TunnelPhase
import dev.warpscout.desktop.tunnel.WindowsAutostart
import kotlinx.coroutines.delay

/**
 * Главный экран WilyScout Desktop (дизайн 1.10.51-beta2-r4 + десктопная адаптивность):
 *  • в компактном окне (< 820 dp) — стройная вертикальная лента;
 *  • в широком окне (≥ 820 dp) — две колонки: слева неоновое кольцо + схема маршрута,
 *    справа живые показатели туннеля, ByeDPI и Топ-3 конфигов.
 */
@Composable
fun HomeScreen(
    state: DesktopUiState,
    controller: DesktopController,
    isWide: Boolean = false,
    onNavigateToScan: () -> Unit,
    onNavigateToRoutes: () -> Unit = {},
    onNavigateToSettings: () -> Unit
) {
    val warp = LocalWarpColors.current
    val phase = state.effectivePhase


    val ringColor by animateColorAsState(
        targetValue = when (phase) {
            TunnelPhase.CONNECTED -> warp.ok
            TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING, TunnelPhase.SCANNING -> warp.neonA
            TunnelPhase.ERROR -> warp.error
            TunnelPhase.OFF -> warp.ringOff
        },
        animationSpec = tween(400),
        label = "ringColor"
    )

    if (isWide) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 20.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                SystemNoticeCards(state = state, controller = controller)
                HeroConnectCard(
                    state = state,
                    controller = controller,
                    ringColor = ringColor,
                    compact = false
                )
                RouteMiniMapCard(
                    state = state,
                    onOpenRoutes = onNavigateToRoutes
                )
            }
            Column(
                modifier = Modifier
                    .weight(1.05f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                UpdateBannerCard(state = state, controller = controller)
                if (state.tunnel.isUp) {
                    LiveTunnelMetricsCard(
                        state = state,
                        controller = controller,
                        onNavigateToScan = onNavigateToScan
                    )
                } else {
                    DesktopQuickStatusCard(
                        state = state,
                        onNavigateToScan = onNavigateToScan,
                        onNavigateToSettings = onNavigateToSettings
                    )
                }
                ActiveByeDpiCard(state = state, controller = controller)
                ShortlistSection(
                    state = state,
                    controller = controller,
                    onNavigateToSettings = onNavigateToSettings
                )
            }
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            SystemNoticeCards(state = state, controller = controller)
            UpdateBannerCard(state = state, controller = controller)
            HeroConnectCard(
                state = state,
                controller = controller,
                ringColor = ringColor,
                compact = true
            )
            RouteMiniMapCard(
                state = state,
                onOpenRoutes = onNavigateToRoutes
            )
            if (state.tunnel.isUp) {
                LiveTunnelMetricsCard(
                    state = state,
                    controller = controller,
                    onNavigateToScan = onNavigateToScan
                )
            }
            ActiveByeDpiCard(state = state, controller = controller)
            ShortlistSection(
                state = state,
                controller = controller,
                onNavigateToSettings = onNavigateToSettings
            )
        }
    }
}

@Composable
private fun SystemNoticeCards(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val isLinux = WindowsAutostart.isLinux()

    if (state.tunnel.needsElevation) {
        WarpCard(
            containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f),
            borderColor = warp.accentOrange.copy(alpha = 0.55f)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.AdminPanelSettings, contentDescription = null, tint = warp.accentOrange, modifier = Modifier.size(20.dp))
                Text(
                    "Нужны права администратора",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Text(
                if (isLinux) "Встроенный туннель создаёт сетевой интерфейс /dev/net/tun и маршруты. Нажмите кнопку ниже — Linux запросит пароль администратора (Polkit / pkexec), и туннель поднимется сам."
                else "Встроенный туннель создаёт виртуальный сетевой адаптер Wintun. Нажмите кнопку ниже — Windows запросит UAC, и туннель поднимется сам.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(
                onClick = { controller.relaunchAsAdministrator(autoConnect = true) },
                colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
            ) {
                Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Перезапустить от администратора и подключиться", style = MaterialTheme.typography.labelMedium)
            }
        }
    } else if (state.settings.backendMode == TunnelBackendMode.BUILTIN_WINTUN && !state.wintunReady) {
        WarpCard(
            containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.4f),
            borderColor = warp.error.copy(alpha = 0.5f)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = warp.error, modifier = Modifier.size(20.dp))
                Text(
                    if (isLinux) "Устройство /dev/net/tun недоступно" else "Драйвер wintun.dll не найден",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Text(
                if (isLinux) "Проверьте, что в ядре Linux загружен модуль tun (sudo modprobe tun), и нажмите «Проверить снова»."
                else "В готовом релизе Windows драйвер уже вшит. При запуске из исходников положите официальный wintun.dll (amd64) в папку bin/ рядом с проектом или переключитесь на внешний движок в Настройках.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedButton(
                onClick = { controller.refreshEngineAndPrivileges() },
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text("Проверить снова", style = MaterialTheme.typography.labelMedium)
            }
        }
    } else if (state.settings.backendMode == TunnelBackendMode.EXTERNAL_AWG && !state.engine.available) {
        WarpCard(
            containerColor = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f),
            borderColor = warp.error.copy(alpha = 0.5f)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = warp.error, modifier = Modifier.size(20.dp))
                Text(
                    "Внешний AmneziaWG не найден",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Text(
                "Можно переключиться на встроенный туннель WilyScout — сторонние программы не понадобятся — или установить AmneziaWG.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = {
                        controller.updateSettings { it.copy(backendMode = TunnelBackendMode.BUILTIN_WINTUN) }
                    },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text("Включить встроенный", style = MaterialTheme.typography.labelMedium)
                }
                OutlinedButton(
                    onClick = { DesktopPlatform.openUrl(EngineLocator.AMNEZIAWG_RELEASES_URL) },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text("Скачать AWG", style = MaterialTheme.typography.labelMedium)
                }
            }
        }
    }
}

@Composable
private fun UpdateBannerCard(state: DesktopUiState, controller: DesktopController) {
    val warp = LocalWarpColors.current
    val upd = state.update
    if (!((upd.available != null && !upd.bannerDismissed) || upd.downloading || upd.installing)) return

    WarpCard(
        containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.30f),
        borderColor = warp.accentOrange.copy(alpha = 0.55f)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Rounded.SystemUpdateAlt, contentDescription = null, tint = warp.accentOrange, modifier = Modifier.size(19.dp))
                Text(
                    text = upd.available?.let { "Доступно обновление ${it.version}" } ?: "Обновление WilyScout",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (!upd.downloading && !upd.installing) {
                IconButton(onClick = { controller.dismissUpdateBanner() }, modifier = Modifier.size(24.dp)) {
                    Icon(Icons.Rounded.Close, contentDescription = "Скрыть", modifier = Modifier.size(16.dp))
                }
            }
        }
        if (upd.statusMessage.isNotBlank()) {
            Text(
                text = upd.statusMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (upd.downloading) {
            if (upd.totalBytes > 0L) {
                LinearProgressIndicator(
                    progress = { upd.progressFraction },
                    modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                    color = warp.accentOrange
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                    color = warp.accentOrange
                )
            }
        } else if (upd.installing) {
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                color = warp.ok
            )
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = { controller.downloadAndInstallUpdate() },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = warp.accentOrange, contentColor = Color.White),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Обновить сейчас", style = MaterialTheme.typography.labelMedium)
                }
                upd.available?.htmlUrl?.takeIf { it.isNotBlank() }?.let { url ->
                    OutlinedButton(
                        onClick = { DesktopPlatform.openUrl(url) },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
                    ) {
                        Text("Релиз", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroConnectCard(
    state: DesktopUiState,
    controller: DesktopController,
    ringColor: Color,
    compact: Boolean
) {
    val warp = LocalWarpColors.current
    val phase = state.effectivePhase

    WarpCard(
        borderColor = if (phase == TunnelPhase.CONNECTED) ringColor.copy(alpha = 0.55f) else warp.cardStroke
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            val statusLabel = when (phase) {
                TunnelPhase.CONNECTED -> {
                    val reg = state.tunnel.exitInfo.regionLabel().takeIf { it != "не определён" }
                    buildString {
                        append("Подключён")
                        if (reg != null) append(" · $reg")
                        if (state.tunnel.exitInfo.warpOn) append(" · warp=on")
                    }
                }
                TunnelPhase.SCANNING -> "Подбираю рабочую точку…"
                TunnelPhase.CONNECTING -> "Подключаюсь…"
                TunnelPhase.RECONNECTING -> "Меняю точку входа…"
                TunnelPhase.ERROR -> state.tunnel.statusMessage
                TunnelPhase.OFF -> "Туннель выключен"
            }

            StatusPill(text = statusLabel, dotColor = if (phase == TunnelPhase.OFF) warp.off else ringColor)

            val scanFrac = if (state.scanning) {
                if (state.scanTotal > 0) (state.scanDone.toFloat() / state.scanTotal.toFloat()).coerceIn(0f, 1f)
                else 0.08f
            } else -1f

            HeroPowerRing(
                phase = phase,
                hasConfig = state.hasConfig,
                enabled = true,
                ringSize = if (compact) 176.dp else 198.dp,
                scanProgress = scanFrac,
                onClick = { controller.onPrimaryButtonClick() }
            )

            val subText = when {
                state.scanning -> {
                    val progressPart = if (state.scanTotal > 0) "${state.scanDone}/${state.scanTotal} · " else ""
                    "$progressPart${state.scanStep}"
                }
                state.tunnel.isBusy -> state.tunnel.statusMessage
                state.tunnel.isUp -> "${state.tunnel.activeEndpoint} · шум ${state.tunnel.activeJunk}"
                state.tunnel.phase == TunnelPhase.ERROR -> state.tunnel.advice ?: state.tunnel.lastError.orEmpty()
                state.hasConfig && state.settings.lastTuneEndpoint.isNotBlank() ->
                    "Готова точка: ${state.settings.lastTuneEndpoint} (${state.settings.lastTuneJunk})"
                else -> "Нажмите на щит или кнопку — WilyScout сам найдёт рабочую точку и поднимет туннель"
            }

            Text(
                text = subText,
                style = MaterialTheme.typography.bodySmall,
                color = if (phase == TunnelPhase.ERROR) warp.error else MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 8.dp)
            )

            if (state.scanning) {
                if (state.scanTotal > 0) {
                    LinearProgressIndicator(
                        progress = { (state.scanDone.toFloat() / state.scanTotal.toFloat()).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                        color = warp.neonA
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                        color = warp.neonA
                    )
                }
            }

            val buttonLabel = when {
                phase == TunnelPhase.CONNECTED -> "Выключить туннель"
                state.scanning -> "Остановить подбор"
                state.tunnel.isBusy -> "Отменить подключение"
                !state.hasConfig -> "Найти точку и подключиться"
                else -> "Включить туннель"
            }

            val buttonColors = when (phase) {
                TunnelPhase.CONNECTED -> ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = MaterialTheme.colorScheme.onSurface
                )
                TunnelPhase.SCANNING, TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING -> ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer
                )
                else -> ButtonDefaults.buttonColors(
                    containerColor = warp.accentOrange,
                    contentColor = Color.White
                )
            }

            Button(
                onClick = { controller.onPrimaryButtonClick() },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = buttonColors
            ) {
                Icon(
                    imageVector = when {
                        phase == TunnelPhase.CONNECTED -> Icons.Rounded.PowerSettingsNew
                        state.scanning || state.tunnel.isBusy -> Icons.Rounded.Stop
                        !state.hasConfig -> Icons.Rounded.Radar
                        else -> Icons.Rounded.PowerSettingsNew
                    },
                    contentDescription = null,
                    modifier = Modifier.size(19.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(buttonLabel, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun DesktopQuickStatusCard(
    state: DesktopUiState,
    onNavigateToScan: () -> Unit,
    onNavigateToSettings: () -> Unit
) {
    val warp = LocalWarpColors.current
    // Статус маршрутов (1.10.56): одна строка, объясняющая, что именно сейчас уходит в туннель.
    // Раньше это можно было увидеть только на экране «Маршруты», а на главной было непонятно,
    // действует выбранный пресет или нет.
    WarpCard {
        // «Свои сайты» (1.10.69): если они заданы, в пресете «Обход РФ» они идут через туннель —
        // так на главной видно, что RuTracker и подобные не уходят напрямую.
        val ownSitesCount = dev.warpscout.desktop.tunnel.OwnSitesCatalog
            .tokens(state.settings.ownSitesTunnel).size
        val ownSitesNote = when {
            ownSitesCount > 0 -> " · свои сайты ($ownSitesCount) — в туннель"
            state.settings.ownSitesTrackers -> " · трекеры РФ — в туннель"
            else -> ""
        }
        val routeLine = when {
            state.tunnel.isUp && state.settings.routeMode == RouteMode.PRESET ->
                "Обход РФ · российские адреса напрямую, остальное — в туннель$ownSitesNote"
            state.tunnel.isUp && state.settings.routeMode == RouteMode.ALL -> "Весь трафик в туннеле"
            state.tunnel.isUp && state.settings.routeMode == RouteMode.LISTS -> "По спискам · выбранные категории в туннеле"
            state.tunnel.isUp && state.settings.routeMode == RouteMode.MANUAL -> "Вручную · свой список адресов"
            state.tunnel.isUp -> "Туннель поднят, маршруты применяются"
            else -> "Маршруты не применяются: туннель выключен"
        }
        val routeModeTitle = when (state.settings.routeMode) {
            RouteMode.PRESET -> "Россия · всё остальное через туннель"
            RouteMode.ALL -> "Весь трафик"
            RouteMode.LISTS -> "По спискам"
            RouteMode.MANUAL -> "Вручную"
        }
        SectionHeader(title = "Маршруты", subtitle = routeModeTitle)
        Text(
            routeLine,
            style = MaterialTheme.typography.bodySmall,
            color = if (state.tunnel.isUp) warp.neonA else MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (state.settings.routeMode == RouteMode.PRESET && state.tunnel.isUp) {
            Text(
                "Проверьте: российские сайты должны открываться без туннеля, зарубежные — через него.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }

    WarpCard {
        SectionHeader(
            title = "Готовность туннеля",
            subtitle = "${state.backendTitle} · приоритет: ${state.settings.tuningPriority.title}"
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = onNavigateToScan,
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Подбор и DPI", style = MaterialTheme.typography.labelMedium, maxLines = 1)
            }
            OutlinedButton(
                onClick = onNavigateToSettings,
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Rounded.Palette, contentDescription = null, tint = warp.neonA, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Дизайн и .conf", style = MaterialTheme.typography.labelMedium, maxLines = 1)
            }
        }
    }
}

@Composable
private fun LiveTunnelMetricsCard(
    state: DesktopUiState,
    controller: DesktopController,
    onNavigateToScan: () -> Unit
) {
    val warp = LocalWarpColors.current
    // Время работы тикает здесь и только здесь: раньше секундный стейт в HomeScreen
    // перерисовывал всю вкладку (кольцо, карту, фоны) каждую секунду.
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(state.tunnel.isUp) {
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }
    WarpCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            MetricChip(
                label = "Вниз",
                value = Formatters.bytes(state.tunnel.rxBytes),
                sub = Formatters.speed(state.tunnel.rxSpeedBps)
            )
            MetricChip(
                label = "Вверх",
                value = Formatters.bytes(state.tunnel.txBytes),
                sub = Formatters.speed(state.tunnel.txSpeedBps)
            )
            val uptimeSec = if (state.tunnel.connectedSinceMs > 0L) (nowMs - state.tunnel.connectedSinceMs) / 1000L else 0L
            MetricChip(
                label = "Время",
                value = Formatters.duration(uptimeSec),
                sub = if (state.tunnel.exitInfo.ip.isNotBlank()) state.tunnel.exitInfo.ip else "активен"
            )
        }

        if (state.tunnel.secondExitActive) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = warp.ok.copy(alpha = 0.12f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(Icons.Rounded.AltRoute, contentDescription = null, tint = warp.ok, modifier = Modifier.size(16.dp))
                    val modeTag = if (state.tunnel.secondExitViaWarp) " · через WARP" else " · напрямую"
                    val checkPart = if (state.tunnel.secondExitCheckOk == true && state.tunnel.secondExitCheckText.isNotBlank()) {
                        "\n✓ ${state.tunnel.secondExitCheckText}"
                    } else ""
                    Text(
                        "Второй выход активен: ${state.tunnel.secondExitServer}$modeTag$checkPart",
                        style = MaterialTheme.typography.labelSmall,
                        color = warp.ok
                    )
                }
            }
        } else if (state.tunnel.secondExitError.isNotBlank()) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = warp.warn.copy(alpha = 0.12f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(Icons.Rounded.AltRoute, contentDescription = null, tint = warp.warn, modifier = Modifier.size(16.dp))
                    Text(
                        "Второй выход не ответил — трафик идёт через WARP",
                        style = MaterialTheme.typography.labelSmall,
                        color = warp.warn
                    )
                }
            }
        }

        if (state.tunnel.exitInfo.isRussianColo) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = warp.warn.copy(alpha = 0.14f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = warp.warn, modifier = Modifier.size(16.dp))
                        Text(
                            "Выход через узел РФ (${state.tunnel.exitInfo.colo}) — YouTube/Telegram могут резаться",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = warp.warn
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { controller.runScan(autoConnectAfter = true, forceFullScan = true) },
                            enabled = !state.scanning,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Text("Искать Европу", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                if (!state.byeDpi.running) controller.startByeDpi(enableSystemProxyOverride = true)
                                onNavigateToScan()
                            },
                            enabled = state.byeDpi.available,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Text("Обход DPI", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                    }
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { controller.switchToNextEndpoint() },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Rounded.SwapHoriz, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(5.dp))
                Text("Другая точка", style = MaterialTheme.typography.labelMedium, maxLines = 1)
            }
            OutlinedButton(
                onClick = {
                    controller.runSiteAndDnsCheck()
                    onNavigateToScan()
                },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Rounded.FactCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(5.dp))
                Text("Проверить сайты", style = MaterialTheme.typography.labelMedium, maxLines = 1)
            }
        }
    }
}

@Composable
private fun ActiveByeDpiCard(state: DesktopUiState, controller: DesktopController) {
    if (!state.byeDpi.running) return
    val warp = LocalWarpColors.current
    WarpCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Rounded.Shield, contentDescription = null, tint = warp.ok, modifier = Modifier.size(18.dp))
                Column {
                    Text(
                        "ByeDPI активен · ${state.byeDpi.socksAddress}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = warp.ok
                    )
                    Text(
                        buildString {
                            append(state.byeDpi.presetTitle)
                            if (!state.byeDpi.bindConnIp.isNullOrBlank()) append(" · мимо WARP (-I ${state.byeDpi.bindConnIp})")
                            if (state.byeDpi.systemProxyEnabled) append(" · PAC ВКЛ")
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            TextButton(
                onClick = { controller.stopByeDpi() },
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text("Стоп", style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable
private fun ShortlistSection(
    state: DesktopUiState,
    controller: DesktopController,
    onNavigateToSettings: () -> Unit
) {
    val warp = LocalWarpColors.current
    if (state.shortlist.isNotEmpty()) {
        WarpCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionHeader(
                    title = "Лучшие конфиги (Топ-3)",
                    subtitle = if (state.settings.lastTuneAtMs > 0L)
                        "Подбор ${Formatters.ago(state.settings.lastTuneAtMs)} · клик переключает сразу"
                    else "Переключение одним нажатием без скана"
                )
                TextButton(
                    onClick = { controller.runScan(autoConnectAfter = state.tunnel.isUp) },
                    enabled = !state.scanning,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text("Обновить", style = MaterialTheme.typography.labelMedium)
                }
            }

            state.shortlist.forEachIndexed { idx, entry ->
                val isSelected = idx == state.settings.activeShortlistIndex
                val isActiveNow = state.tunnel.isUp && state.tunnel.activeEndpoint == entry.endpoint
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(enabled = !state.scanning) { controller.switchToShortlist(idx) },
                    shape = RoundedCornerShape(10.dp),
                    color = if (isActiveNow) warp.ok.copy(alpha = 0.14f)
                    else if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.28f)
                    else warp.surfaceHigh.copy(alpha = 0.55f),
                    border = BorderStroke(
                        1.dp,
                        if (isActiveNow) warp.ok.copy(alpha = 0.55f)
                        else if (isSelected) MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
                        else Color.Transparent
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${idx + 1}) ${entry.endpoint} · ${entry.junkName}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (isActiveNow || isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val detail = buildString {
                                if (entry.resourcesTotal > 0) append("сайты ${entry.resourcesOk}/${entry.resourcesTotal} · ")
                                if (entry.score > 0) append("${entry.score} б.")
                                if (isActiveNow) append(if (isNotEmpty()) " · работает" else "работает")
                            }
                            if (detail.isNotBlank()) {
                                Text(
                                    text = detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (isActiveNow) warp.ok else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Icon(
                            imageVector = if (isActiveNow) Icons.Rounded.CheckCircle else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            tint = if (isActiveNow) warp.ok else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }
    } else if (!state.scanning) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                state.backendTitle,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            TextButton(onClick = onNavigateToSettings, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                Text("Настройки / импорт .conf", style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
private fun MetricChip(label: String, value: String, sub: String) {
    Column(horizontalAlignment = Alignment.Start) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        Text(sub, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
