package dev.warpscout.desktop.ui

import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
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
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.storage.DesignStyle
import dev.warpscout.desktop.tunnel.TunnelPhase

/**
 * Живой фирменный фон окна WilyScout Desktop (из макетов 1.10.51-beta2-r4):
 *  • Премиум: тёплый глубокий градиент + мягкое радиальное свечение состояния;
 *  • Нежный: пастельный фон + акварельные пятна двух оттенков;
 *  • Стекло: космический градиент + двойное неоновое свечение за матовыми карточками;
 *  • Классический: ровная поверхность.
 */
@Composable
fun DesignBackdrop(
    phase: TunnelPhase,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val warp = LocalWarpColors.current
    val glowAccent = when (phase) {
        TunnelPhase.CONNECTED -> if (warp.designStyle == DesignStyle.GLASS) warp.neonA else warp.ok
        TunnelPhase.ERROR -> warp.error
        TunnelPhase.SCANNING, TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING -> warp.neonA
        TunnelPhase.OFF -> warp.neonA
    }

    Box(modifier = modifier.fillMaxSize()) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawRect(
                brush = Brush.verticalGradient(
                    colors = listOf(warp.bg0, warp.bg1)
                )
            )
            when (warp.designStyle) {
                DesignStyle.CLASSIC -> Unit
                DesignStyle.PREMIUM -> {
                    val alphaTop = if (warp.isDark) {
                        if (phase == TunnelPhase.CONNECTED) 0.22f else 0.17f
                    } else 0.14f
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(glowAccent.copy(alpha = alphaTop), Color.Transparent),
                            center = Offset(size.width * 0.5f, size.height * 0.22f),
                            radius = size.maxDimension * 0.62f
                        ),
                        center = Offset(size.width * 0.5f, size.height * 0.22f),
                        radius = size.maxDimension * 0.62f
                    )
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.neonB.copy(alpha = alphaTop * 0.45f), Color.Transparent),
                            center = Offset(size.width * 0.85f, size.height * 0.85f),
                            radius = size.maxDimension * 0.52f
                        ),
                        center = Offset(size.width * 0.85f, size.height * 0.85f),
                        radius = size.maxDimension * 0.52f
                    )
                }
                DesignStyle.SOFT -> {
                    val a1 = if (warp.isDark) 0.20f else 0.48f
                    val a2 = if (warp.isDark) 0.16f else 0.42f
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.neonA.copy(alpha = a1), Color.Transparent),
                            center = Offset(size.width * 0.14f, size.height * 0.16f),
                            radius = size.maxDimension * 0.58f
                        ),
                        center = Offset(size.width * 0.14f, size.height * 0.16f),
                        radius = size.maxDimension * 0.58f
                    )
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.partner.copy(alpha = a2), Color.Transparent),
                            center = Offset(size.width * 0.86f, size.height * 0.78f),
                            radius = size.maxDimension * 0.62f
                        ),
                        center = Offset(size.width * 0.86f, size.height * 0.78f),
                        radius = size.maxDimension * 0.62f
                    )
                }
                DesignStyle.GLASS -> {
                    val a1 = if (warp.isDark) 0.28f else 0.24f
                    val a2 = if (warp.isDark) 0.24f else 0.20f
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.neonA.copy(alpha = a1), Color.Transparent),
                            center = Offset(size.width * 0.18f, size.height * 0.20f),
                            radius = size.maxDimension * 0.58f
                        ),
                        center = Offset(size.width * 0.18f, size.height * 0.20f),
                        radius = size.maxDimension * 0.58f
                    )
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.neonB.copy(alpha = a2), Color.Transparent),
                            center = Offset(size.width * 0.84f, size.height * 0.76f),
                            radius = size.maxDimension * 0.62f
                        ),
                        center = Offset(size.width * 0.84f, size.height * 0.76f),
                        radius = size.maxDimension * 0.62f
                    )
                }
            }
        }
        content()
    }
}

/**
 * Фирменная круглая кнопка-кольцо со щитом лисы (из WilyScout 1.10.51-beta2-r4 `ring.js`).
 */
@Composable
fun HeroPowerRing(
    phase: TunnelPhase,
    hasConfig: Boolean,
    enabled: Boolean,
    ringSize: Dp = 178.dp,
    onClick: () -> Unit
) {
    val warp = LocalWarpColors.current
    val shield = rememberFoxShieldBitmap()
    val infinite = rememberInfiniteTransition(label = "heroRing")
    val spinAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1550, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "spin"
    )
    val breath by infinite.animateFloat(
        initialValue = 0.78f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1800, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "breath"
    )

    val isBusy = phase == TunnelPhase.SCANNING || phase == TunnelPhase.CONNECTING || phase == TunnelPhase.RECONNECTING
    val ringColorA = when (phase) {
        TunnelPhase.CONNECTED -> if (warp.designStyle == DesignStyle.GLASS) warp.neonA else warp.ok
        TunnelPhase.ERROR -> warp.error
        TunnelPhase.SCANNING, TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING -> warp.neonA
        TunnelPhase.OFF -> warp.ringOff
    }
    val ringColorB = when (phase) {
        TunnelPhase.CONNECTED -> if (warp.designStyle == DesignStyle.GLASS) warp.neonB else warp.ok.copy(alpha = 0.78f)
        TunnelPhase.ERROR -> warp.error.copy(alpha = 0.72f)
        TunnelPhase.SCANNING, TunnelPhase.CONNECTING, TunnelPhase.RECONNECTING -> warp.neonB
        TunnelPhase.OFF -> warp.ringOff
    }
    val actionLabel = when {
        phase == TunnelPhase.CONNECTED -> "Отключить"
        isBusy -> "Остановить"
        !hasConfig -> "Подобрать"
        else -> "Подключить"
    }

    Box(
        modifier = Modifier
            .size(ringSize + 24.dp)
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(size.width / 2f, size.height / 2f)
            val outerR = (size.minDimension / 2f) - 10.dp.toPx()
            val strokePx = 6.dp.toPx()

            // Мягкое внешнее свечение (ореол)
            if (phase == TunnelPhase.CONNECTED || isBusy || phase == TunnelPhase.ERROR) {
                val glowAlpha = (if (phase == TunnelPhase.CONNECTED) 0.34f else 0.28f) * breath
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(ringColorA.copy(alpha = glowAlpha), Color.Transparent),
                        center = c,
                        radius = size.minDimension / 2f
                    ),
                    center = c,
                    radius = size.minDimension / 2f
                )
            }

            // Внутренний диск кнопки
            drawCircle(
                brush = Brush.verticalGradient(
                    colors = listOf(warp.discA, warp.discB),
                    startY = c.y - outerR,
                    endY = c.y + outerR
                ),
                radius = outerR - strokePx * 0.7f,
                center = c
            )

            // Базовая дорожка кольца
            drawCircle(
                color = warp.ringOff.copy(alpha = if (phase == TunnelPhase.OFF) 0.9f else 0.35f),
                radius = outerR,
                center = c,
                style = Stroke(width = strokePx)
            )

            // Активное неоновое кольцо / вращающаяся дуга
            val arcTopLeft = Offset(c.x - outerR, c.y - outerR)
            val arcSize = Size(outerR * 2f, outerR * 2f)
            when {
                isBusy -> {
                    rotate(degrees = spinAngle, pivot = c) {
                        drawArc(
                            brush = Brush.sweepGradient(
                                colors = listOf(Color.Transparent, ringColorA, ringColorB),
                                center = c
                            ),
                            startAngle = 0f,
                            sweepAngle = 155f,
                            useCenter = false,
                            topLeft = arcTopLeft,
                            size = arcSize,
                            style = Stroke(width = strokePx + 1.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }
                }
                phase == TunnelPhase.CONNECTED || phase == TunnelPhase.ERROR -> {
                    drawCircle(
                        brush = Brush.sweepGradient(
                            colors = listOf(ringColorA, ringColorB, ringColorA),
                            center = c
                        ),
                        radius = outerR,
                        center = c,
                        style = Stroke(width = strokePx + 0.5.dp.toPx())
                    )
                }
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (shield != null) {
                Image(
                    bitmap = shield,
                    contentDescription = null,
                    modifier = Modifier.size(56.dp)
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = null,
                    tint = if (phase == TunnelPhase.OFF) MaterialTheme.colorScheme.onSurfaceVariant else ringColorA,
                    modifier = Modifier.size(44.dp)
                )
            }
            Text(
                text = actionLabel,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = when (phase) {
                    TunnelPhase.CONNECTED -> if (warp.designStyle == DesignStyle.GLASS) warp.neonA else warp.ok
                    TunnelPhase.ERROR -> warp.error
                    TunnelPhase.OFF -> MaterialTheme.colorScheme.onSurface
                    else -> warp.neonA
                }
            )
            if (isBusy) {
                Text(
                    text = if (phase == TunnelPhase.SCANNING) "подбор…" else "связь…",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/**
 * Интерактивная мини-карта маршрута (из `screen_route.xml` / `map.js` 1.10.51-beta2-r4):
 * наглядно показывает цепочку «Ваш ПК → WARP → 2-й выход» поверх стилизованной карты.
 */
@Composable
fun RouteMiniMapCard(
    state: DesktopUiState,
    onOpenRoutes: () -> Unit,
    modifier: Modifier = Modifier
) {
    val warp = LocalWarpColors.current
    val t = state.tunnel
    val isUp = t.isUp
    val secondOn = state.settings.secondExitEnabled && state.settings.secondExitConf.isNotBlank()
    val secondUp = t.secondExitActive

    val warpNodeTitle = when {
        isUp -> t.exitInfo.regionLabel().takeIf { it != "не определён" } ?: t.activeEndpoint.substringBefore(':')
        state.settings.lastTuneEndpoint.isNotBlank() -> state.settings.lastTuneEndpoint.substringBefore(':')
        else -> "WARP"
    }
    val warpNodeSub = when {
        isUp && t.exitInfo.ip.isNotBlank() -> t.exitInfo.ip
        isUp -> t.activeEndpoint
        else -> "Не подключён"
    }
    val secondNodeTitle = when {
        secondUp && t.secondExitServer.isNotBlank() -> t.secondExitServer
        secondOn -> "2-й выход"
        else -> "Напрямую"
    }
    val secondNodeSub = when {
        secondUp && t.secondExitViaWarp -> "Double-Hop"
        secondUp -> "Активен"
        secondOn -> "Настроен"
        else -> "Без 2-го"
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(warp.cardCornerDp))
            .clickable(onClick = onOpenRoutes),
        shape = RoundedCornerShape(warp.cardCornerDp),
        color = warp.mapBg,
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, warp.cardStroke)
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            // Стилизованный фон карты (кварталы и дороги в цветах выбранной темы)
            Canvas(modifier = Modifier.matchParentSize()) {
                val w = size.width
                val h = size.height
                // Блоки-кварталы
                val blocks = listOf(
                    Triple(0.04f, 0.10f, Pair(0.18f, 0.28f)),
                    Triple(0.27f, 0.08f, Pair(0.22f, 0.24f)),
                    Triple(0.56f, 0.12f, Pair(0.16f, 0.30f)),
                    Triple(0.77f, 0.09f, Pair(0.19f, 0.26f)),
                    Triple(0.08f, 0.62f, Pair(0.20f, 0.28f)),
                    Triple(0.36f, 0.66f, Pair(0.24f, 0.24f)),
                    Triple(0.68f, 0.60f, Pair(0.24f, 0.30f))
                )
                for ((x, y, sz) in blocks) {
                    drawRoundRect(
                        color = warp.mapBlock.copy(alpha = 0.72f),
                        topLeft = Offset(w * x, h * y),
                        size = Size(w * sz.first, h * sz.second),
                        cornerRadius = CornerRadius(8.dp.toPx(), 8.dp.toPx())
                    )
                }
                // Линии-дороги
                drawLine(warp.mapRoad, Offset(0f, h * 0.48f), Offset(w, h * 0.48f), strokeWidth = 1.5.dp.toPx())
                drawLine(warp.mapRoad, Offset(w * 0.31f, 0f), Offset(w * 0.31f, h), strokeWidth = 1.2.dp.toPx())
                drawLine(warp.mapRoad, Offset(w * 0.69f, 0f), Offset(w * 0.69f, h), strokeWidth = 1.2.dp.toPx())
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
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
                        Icon(
                            Icons.Rounded.AltRoute,
                            contentDescription = null,
                            tint = warp.neonA,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            "Схема маршрута",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            state.settings.routeMode.title.substringBefore(" ("),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Icon(
                            Icons.Rounded.ChevronRight,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }

                // Цепочка узлов маршрута: ПК ──▶ WARP ──▶ Второй выход
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RouteNodeChip(
                        icon = Icons.Rounded.Computer,
                        title = "Ваш ПК",
                        subtitle = if (isUp) t.activeJunk.ifBlank { "туннель" } else "Локально",
                        accent = MaterialTheme.colorScheme.primary,
                        active = isUp,
                        modifier = Modifier.weight(1f)
                    )
                    RouteConnector(
                        color = if (isUp) warp.ok else warp.ringOff,
                        dashed = !isUp
                    )
                    RouteNodeChip(
                        icon = Icons.Rounded.Shield,
                        title = warpNodeTitle,
                        subtitle = warpNodeSub,
                        accent = if (isUp) warp.ok else warp.neonA,
                        active = isUp,
                        modifier = Modifier.weight(1.15f)
                    )
                    RouteConnector(
                        color = when {
                            secondUp -> warp.blue
                            secondOn -> warp.blue.copy(alpha = 0.55f)
                            else -> warp.ringOff
                        },
                        dashed = !secondUp
                    )
                    RouteNodeChip(
                        icon = if (secondOn) Icons.Rounded.Public else Icons.Rounded.Language,
                        title = secondNodeTitle,
                        subtitle = secondNodeSub,
                        accent = if (secondUp) warp.blue else MaterialTheme.colorScheme.onSurfaceVariant,
                        active = secondUp,
                        modifier = Modifier.weight(1.1f)
                    )
                }
            }
        }
    }
}

@Composable
private fun RouteConnector(color: Color, dashed: Boolean) {
    Canvas(
        modifier = Modifier
            .width(20.dp)
            .height(12.dp)
    ) {
        val y = size.height / 2f
        val effect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(5f, 4f)) else null
        drawLine(
            color = color,
            start = Offset(0f, y),
            end = Offset(size.width, y),
            strokeWidth = 2.2.dp.toPx(),
            cap = StrokeCap.Round,
            pathEffect = effect
        )
    }
}

@Composable
private fun RouteNodeChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    accent: Color,
    active: Boolean,
    modifier: Modifier = Modifier
) {
    val warp = LocalWarpColors.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = warp.cardBg.copy(alpha = if (warp.isDark) 0.90f else 0.94f),
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(
            width = if (active) 1.2.dp else 1.dp,
            color = if (active) accent.copy(alpha = 0.55f) else warp.cardStroke
        )
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(16.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
