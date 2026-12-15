package dev.warpscout.desktop.ui

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.storage.ThemeMode
import dev.warpscout.desktop.tunnel.TunnelPhase
import dev.warpscout.desktop.tunnel.WindowsAutostart

enum class DesktopTab(val title: String, val icon: ImageVector) {
    HOME("Главная", Icons.Rounded.PowerSettingsNew),
    SCAN("Подбор", Icons.Rounded.Radar),
    ROUTES("Маршруты", Icons.Rounded.AltRoute),
    SETTINGS("Настройки", Icons.Rounded.Tune),
    LOG("Журнал", Icons.Rounded.Terminal)
}

@Composable
fun DesktopApp(
    controller: DesktopController,
    trayAvailable: Boolean,
    onMinimizeToTray: () -> Unit,
    /** Видно ли окно на экране: когда оно спрятано в трей, кадровые циклы анимаций спят. */
    windowVisible: Boolean = true
) {
    val state by controller.state.collectAsState()
    var activeTab by remember { mutableStateOf(DesktopTab.HOME) }

    WarpScoutTheme(
        mode = state.settings.theme,
        designStyle = state.settings.designStyle,
        softTone = state.settings.softTone,
        glassTone = state.settings.glassTone,
        uiScale = state.settings.uiScale
    ) {
        val warp = LocalWarpColors.current
        val shield = rememberFoxShieldBitmap()
        // 1.10.77: один объект на всё окно — растр фона, растр карты и режим «меньше движения».
        // Провайдер ниже раздаёт его всем экранам, поэтому фон и карта рисуются один раз,
        // а не заново на каждую строку журнала и каждое обновление статистики туннеля.
        val motion = remember(state.settings.reduceMotion) {
            VisualMotionSettings(
                reduceAnimations = state.settings.reduceMotion ||
                    VisualMotionSettings.fromEnvironment().reduceAnimations
            )
        }
        val phase = state.effectivePhase
        val dotColor = when (phase) {
            TunnelPhase.CONNECTED -> warp.ok
            TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING, TunnelPhase.SCANNING -> warp.neonA
            TunnelPhase.ERROR -> warp.error
            TunnelPhase.OFF -> warp.off
        }

        val toggleDarkLight: () -> Unit = {
            val nextTheme = if (warp.isDark) ThemeMode.LIGHT else ThemeMode.DARK
            controller.updateSettings { it.copy(theme = nextTheme) }
        }

        val statusSubtitle = when (phase) {
            TunnelPhase.CONNECTED -> state.tunnel.activeEndpoint
            TunnelPhase.SCANNING -> "Идёт подбор…"
            TunnelPhase.CONNECTING -> "Подключение…"
            TunnelPhase.RECONNECTING -> "Переподключение…"
            TunnelPhase.ERROR -> "Ошибка"
            TunnelPhase.OFF -> "${if (WindowsAutostart.isLinux()) "Linux" else "Windows"} · v${state.update.currentVersion}"
        }

        if (!state.settings.welcomeShown) {
            CompositionLocalProvider(LocalUiLanguage provides state.settings.interfaceLanguage) {
                WelcomeDialog(controller = controller, onDismiss = { controller.updateSettings { it.copy(welcomeShown = true) } })
            }
        }

        // Кадры и растр-кэши — внутрь провайдера: экраны берут их из CompositionLocal.
        CompositionLocalProvider(
            LocalUiLanguage provides state.settings.interfaceLanguage,
            LocalVisualMotion provides motion,
            LocalWindowFocused provides windowVisible
        ) {
            DesignBackdrop(phase = phase) {
                BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                    val isWide = maxWidth >= 820.dp

                    if (isWide) {
                        // --- Широкий десктопный режим: боковая навигация слева + просторная рабочая область ---
                        Row(modifier = Modifier.fillMaxSize()) {
                            DesktopSideRail(
                                state = state,
                                activeTab = activeTab,
                                onSelectTab = { activeTab = it },
                                shield = shield,
                                dotColor = dotColor,
                                statusSubtitle = statusSubtitle,
                                trayAvailable = trayAvailable,
                                onScaleChange = { controller.setUiScale(it) },
                                onToggleTheme = toggleDarkLight,
                                onMinimizeToTray = onMinimizeToTray
                            )
                            VerticalDivider(color = warp.cardStroke)
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxHeight()
                            ) {
                                BannerStrip(state = state, onDismiss = { controller.clearBanner() })
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .weight(1f)
                                ) {
                                    ActiveTabContent(
                                        activeTab = activeTab,
                                        isWide = true,
                                        state = state,
                                        controller = controller,
                                        onSelectTab = { activeTab = it }
                                    )
                                }
                            }
                        }
                    } else {
                        // --- Компактный режим (540×750 по умолчанию): аккуратный топ-бар + нижняя навигация ---
                        Scaffold(
                            containerColor = Color.Transparent,
                            contentColor = MaterialTheme.colorScheme.onSurface,
                            topBar = {
                                Surface(
                                    color = warp.navBg,
                                    contentColor = MaterialTheme.colorScheme.onSurface,
                                    tonalElevation = 0.dp
                                ) {
                                    Column {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 16.dp, vertical = 10.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                                            ) {
                                                if (shield != null) {
                                                    Image(
                                                        bitmap = shield,
                                                        contentDescription = null,
                                                        modifier = Modifier.size(32.dp)
                                                    )
                                                }
                                                Column {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                                    ) {
                                                        Text(
                                                            "WilyScout",
                                                            style = MaterialTheme.typography.titleMedium,
                                                            fontWeight = FontWeight.Bold
                                                        )
                                                        Box(
                                                            modifier = Modifier
                                                                .size(8.dp)
                                                                .clip(CircleShape)
                                                                .background(dotColor)
                                                        )
                                                    }
                                                    Text(
                                                        text = statusSubtitle,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }

                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                IconButton(onClick = toggleDarkLight) {
                                                    Icon(
                                                        imageVector = if (warp.isDark) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                                        contentDescription = "Сменить тему",
                                                        modifier = Modifier.size(19.dp)
                                                    )
                                                }
                                                if (trayAvailable) {
                                                    IconButton(onClick = onMinimizeToTray) {
                                                        Icon(
                                                            imageVector = Icons.Rounded.KeyboardArrowDown,
                                                            contentDescription = "Свернуть в трей",
                                                            modifier = Modifier.size(22.dp)
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                        HorizontalDivider(color = warp.cardStroke)
                                    }
                                }
                            },
                            bottomBar = {
                                Surface(
                                    color = warp.navBg,
                                    contentColor = MaterialTheme.colorScheme.onSurface,
                                    tonalElevation = 0.dp
                                ) {
                                    Column {
                                        HorizontalDivider(color = warp.cardStroke)
                                        NavigationBar(
                                            containerColor = Color.Transparent,
                                            tonalElevation = 0.dp
                                        ) {
                                            DesktopTab.entries.forEach { tab ->
                                                NavigationBarItem(
                                                    selected = activeTab == tab,
                                                    onClick = { activeTab = tab },
                                                    icon = {
                                                        Icon(
                                                            tab.icon,
                                                            contentDescription = tab.title,
                                                            modifier = Modifier.size(20.dp)
                                                        )
                                                    },
                                                    label = { Text(tab.title, fontSize = 11.sp, maxLines = 1) },
                                                    colors = NavigationBarItemDefaults.colors(
                                                        selectedIconColor = warp.accentOrange,
                                                        selectedTextColor = warp.accentOrange,
                                                        indicatorColor = warp.accentOrange.copy(alpha = 0.16f)
                                                    )
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        ) { innerPadding ->
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(innerPadding)
                            ) {
                                BannerStrip(state = state, onDismiss = { controller.clearBanner() })
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .weight(1f)
                                ) {
                                    ActiveTabContent(
                                        activeTab = activeTab,
                                        isWide = false,
                                        state = state,
                                        controller = controller,
                                        onSelectTab = { activeTab = it }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DesktopSideRail(
    state: DesktopUiState,
    activeTab: DesktopTab,
    onSelectTab: (DesktopTab) -> Unit,
    shield: androidx.compose.ui.graphics.ImageBitmap?,
    dotColor: Color,
    statusSubtitle: String,
    trayAvailable: Boolean,
    onScaleChange: (Float) -> Unit,
    onToggleTheme: () -> Unit,
    onMinimizeToTray: () -> Unit
) {
    val warp = LocalWarpColors.current
    Surface(
        modifier = Modifier
            .width(214.dp)
            .fillMaxHeight(),
        color = warp.navBg,
        contentColor = MaterialTheme.colorScheme.onSurface,
        tonalElevation = 0.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 12.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                // Шапка бренда
                Row(
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (shield != null) {
                        Image(bitmap = shield, contentDescription = null, modifier = Modifier.size(36.dp))
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                "WilyScout",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1
                            )
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(dotColor)
                            )
                        }
                        Text(
                            text = statusSubtitle,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                HorizontalDivider(color = warp.cardStroke)

                // Пункты навигации
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    DesktopTab.entries.forEach { tab ->
                        val selected = activeTab == tab
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { onSelectTab(tab) },
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) warp.accentOrange.copy(alpha = 0.16f) else Color.Transparent,
                            border = if (selected) BorderStroke(1.dp, warp.accentOrange.copy(alpha = 0.35f)) else null
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(
                                    tab.icon,
                                    contentDescription = tab.title,
                                    tint = if (selected) warp.accentOrange else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = tab.title,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    color = if (selected) warp.accentOrange else MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                    }
                }
            }

            // Нижний блок: дизайн, тема, трей
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                HorizontalDivider(color = warp.cardStroke)
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = warp.cardBg,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                    border = BorderStroke(1.dp, warp.cardStroke),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = "Стиль: ${state.settings.designStyle.title}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "Шрифт",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            InlinePercentScaleControl(
                                scale = state.settings.uiScale,
                                onScaleChange = onScaleChange,
                                compact = true
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilledTonalButton(
                        onClick = onToggleTheme,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(
                            imageVector = if (warp.isDark) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = "Тема",
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(5.dp))
                        Text(if (warp.isDark) "Свет" else "Тьма", style = MaterialTheme.typography.labelMedium)
                    }
                    if (trayAvailable) {
                        OutlinedButton(
                            onClick = onMinimizeToTray,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "В трей", modifier = Modifier.size(17.dp))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BannerStrip(state: DesktopUiState, onDismiss: () -> Unit) {
    state.banner?.let { msg ->
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 6.dp),
            shape = RoundedCornerShape(12.dp),
            color = if (state.bannerIsError) MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.85f)
            else MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.72f)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = msg,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f)
                )
                IconButton(onClick = onDismiss, modifier = Modifier.size(24.dp)) {
                    Icon(Icons.Rounded.Close, contentDescription = "Закрыть", modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}

@Composable
private fun ActiveTabContent(
    activeTab: DesktopTab,
    isWide: Boolean,
    state: DesktopUiState,
    controller: DesktopController,
    onSelectTab: (DesktopTab) -> Unit
) {
    Crossfade(
        targetState = activeTab,
        animationSpec = tween(durationMillis = 180),
        label = "tabCrossfade"
    ) { tab ->
        when (tab) {
            DesktopTab.HOME -> HomeScreen(
                state = state,
                controller = controller,
                isWide = isWide,
                onNavigateToScan = { onSelectTab(DesktopTab.SCAN) },
                onNavigateToRoutes = { onSelectTab(DesktopTab.ROUTES) },
                onNavigateToSettings = { onSelectTab(DesktopTab.SETTINGS) }
            )
            DesktopTab.SCAN -> ScanScreen(state = state, controller = controller)
            DesktopTab.ROUTES -> RoutesScreen(state = state, controller = controller)
            DesktopTab.SETTINGS -> SettingsScreen(state = state, controller = controller)
            DesktopTab.LOG -> LogScreen(state = state, controller = controller)
        }
    }
}
