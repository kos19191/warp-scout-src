package dev.warpscout.desktop.ui

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalDensity
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.warpscout.desktop.engine.DesktopUiState
import dev.warpscout.desktop.storage.DesignStyle
import dev.warpscout.desktop.tunnel.TunnelPhase
import kotlin.math.*

private const val FLASH_MS = 1500L

/** Минимальный шаг кадра для вращающихся элементов: ~30 fps вместо 60. */
private const val FRAME_THROTTLE_MS = 33L
private const val ROUTE_DRAW_MS = 1100L
private const val ROUTE_BRANCH_MS = 450L
private const val TAU_F = (PI * 2.0).toFloat()

private fun easeOutCubic(x: Float): Float = 1f - (1f - x.coerceIn(0f, 1f)).pow(3)
private fun easeInOutQuad(e: Float): Float {
    val x = e.coerceIn(0f, 1f)
    return if (x < 0.5f) 2f * x * x else 1f - (-2f * x + 2f).pow(2) / 2f
}

private fun blendColor(a: Color, b: Color, t: Float): Color = lerp(a, b, t.coerceIn(0f, 1f))

/**
 * Фирменный фон окна WilyScout Desktop — 1-в-1 с Android `PremiumBackdrop.kt` и `DesignBackdrop.kt` (v1.10.51-beta3):
 *  • Премиум: тёплая темнота, радиальное свечение за кнопкой, диагональные светящиеся линии и полупрозрачные плоскости;
 *  • Нежный: акварельные пятна двух оттенков, 2 плавные синусоидальные волны внизу и 9 тихих кружков/колец;
 *  • Стекло: глубокий фон с двумя неоновыми пятнами, тонкая сетка точек и перспективная неоновая сетка у низа;
 *  • Классический: ровная поверхность.
 */
@Composable
fun DesignBackdrop(
    phase: TunnelPhase,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val warp = LocalWarpColors.current
    val motion = LocalVisualMotion.current
    val acc = when (phase) {
        TunnelPhase.ERROR -> warp.error
        else -> warp.neonA
    }

    Box(modifier = modifier.fillMaxSize()) {
        // 1.10.77: фон статичен — рисуем его один раз на битмап и перерисовываем только при смене
        // размера окна, темы или дизайна, а не на каждую рекомпозицию и не на каждую строку журнала.
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (size.width <= 0f || size.height <= 0f) return@Canvas
            drawBackdropCached(
                holder = motion.backdropCache,
                key = backdropCacheKey(warp, acc),
                content = { drawBackdropBody(warp, acc) }
            )
        }
        content()
    }
}

/** Сколько пикселей готовы отдать под полноэкранный кэш фона (≈24 МБ). */
private const val BACKDROP_CACHE_BUDGET_PX = 6_000_000

/**
 * Рисует статичный фон через растр-кэш.
 *
 * Экономия: при любой рекомпозиции (новая строка журнала, шаг подбора, статистика раз в 1,5 с)
 * фон больше не пересчитывает сотни примитивов и градиентов — вместо этого один `drawImage`.
 * На очень больших окнах (2K/4K) кэш отключается, чтобы не держать десятки мегабайт.
 */
private fun DrawScope.drawBackdropCached(
    holder: BitmapCacheHolder,
    key: Any,
    content: DrawScope.() -> Unit
) {
    if (size.width <= 0f || size.height <= 0f) return
    if (size.width.toLong() * size.height.toLong() > BACKDROP_CACHE_BUDGET_PX) {
        content()
        return
    }
    drawCachedBitmap(holder, key, scale = 1f, content = content)
}

/** Ключ кэша фона: меняется только при смене палитры, стиля или фазы ошибки. */
private fun backdropCacheKey(warp: WarpSemanticColors, acc: Color): Any {
    var key = warp.designStyle.hashCode()
    key = 31 * key + warp.isDark.hashCode()
    key = 31 * key + warp.bg0.hashCode()
    key = 31 * key + warp.bg1.hashCode()
    key = 31 * key + warp.neonA.hashCode()
    key = 31 * key + warp.neonB.hashCode()
    key = 31 * key + warp.partner.hashCode()
    key = 31 * key + acc.hashCode()
    return key
}

/** Сам рисунок фона (перенесён без изменений геометрии и цветов). */
private fun DrawScope.drawBackdropBody(warp: WarpSemanticColors, acc: Color) {
    val w = size.width
    val h = size.height
    if (w <= 0f || h <= 0f) return
    val d = density

    when (warp.designStyle) {
        DesignStyle.CLASSIC -> {
            drawRect(brush = Brush.verticalGradient(listOf(warp.bg0, warp.bg1)))
        }

        DesignStyle.PREMIUM -> {
            // 1-в-1 с PremiumBackdrop.kt
            drawRect(
                brush = Brush.verticalGradient(
                    0f to warp.bg1,
                    0.55f to warp.bg0,
                    1f to warp.bg1
                )
            )
            val dark = warp.isDark
            val cy = h * 0.36f
            val a = if (dark) 0.50f else 0.28f
            val pa = if (dark) 0.05f else 0.035f

            // Боковые и верхние полупрозрачные плоскости
            fun drawPlane(pts: List<Offset>, alpha: Float, g0: Offset, g1: Offset) {
                val path = Path().apply {
                    moveTo(pts[0].x, pts[0].y)
                    for (i in 1 until pts.size) lineTo(pts[i].x, pts[i].y)
                    close()
                }
                drawPath(
                    path = path,
                    brush = Brush.linearGradient(
                        colors = listOf(acc.copy(alpha = alpha), Color.Transparent),
                        start = g0,
                        end = g1
                    )
                )
            }
            val topH = h * 0.20f
            drawPlane(listOf(Offset(0f, 0f), Offset(w * 0.45f, 0f), Offset(0f, topH)), pa * 0.8f, Offset.Zero, Offset(w * 0.2f, topH * 0.55f))
            drawPlane(listOf(Offset(w, 0f), Offset(w * 0.55f, 0f), Offset(w, topH)), pa * 0.8f, Offset(w, 0f), Offset(w * 0.8f, topH * 0.55f))
            drawPlane(listOf(Offset(0f, cy - w * 0.18f), Offset(w * 0.28f, cy + w * 0.10f), Offset(0f, cy + w * 0.38f)), pa, Offset(0f, cy), Offset(w * 0.28f, cy))
            drawPlane(listOf(Offset(w, cy - w * 0.18f), Offset(w * 0.72f, cy + w * 0.10f), Offset(w, cy + w * 0.38f)), pa, Offset(w, cy), Offset(w * 0.72f, cy))

            // Свечение за главной кнопкой
            val glowR = min(w, h) * 0.85f
            drawCircle(
                brush = Brush.radialGradient(
                    0f to acc.copy(alpha = if (dark) 0.14f else 0.08f),
                    0.5f to acc.copy(alpha = if (dark) 0.05f else 0.03f),
                    1f to Color.Transparent,
                    center = Offset(w * 0.5f, cy),
                    radius = glowR
                ),
                center = Offset(w * 0.5f, cy),
                radius = glowR
            )

            // Диагональные линии с мягким свечением
            fun diagLine(x0: Float, y0: Float, x1: Float, y1: Float, alpha: Float, withGlow: Boolean) {
                val s = Offset(x0, y0)
                val e = Offset(x1, y1)
                if (withGlow) {
                    drawLine(
                        brush = Brush.linearGradient(
                            0f to Color.Transparent,
                            0.45f to acc.copy(alpha = alpha * 0.16f),
                            0.6f to acc.copy(alpha = alpha * 0.13f),
                            1f to Color.Transparent,
                            start = s, end = e
                        ),
                        start = s, end = e, strokeWidth = 8f * d, cap = StrokeCap.Round
                    )
                }
                drawLine(
                    brush = Brush.linearGradient(
                        0f to Color.Transparent,
                        0.45f to acc.copy(alpha = alpha),
                        0.6f to acc.copy(alpha = alpha * 0.8f),
                        1f to Color.Transparent,
                        start = s, end = e
                    ),
                    start = s, end = e, strokeWidth = 1.2f * d, cap = StrokeCap.Round
                )
            }
            diagLine(-w * 0.05f, cy - w * 0.45f, w * 0.60f, cy + w * 0.04f, a, dark)
            diagLine(w * 1.05f, cy - w * 0.45f, w * 0.40f, cy + w * 0.04f, a, dark)
            diagLine(-w * 0.02f, cy + w * 0.04f, w * 0.42f, cy + w * 0.44f, a * 0.72f, dark)
            diagLine(w * 1.02f, cy + w * 0.04f, w * 0.58f, cy + w * 0.44f, a * 0.72f, dark)
            diagLine(-w * 0.05f, h * 0.88f, w * 0.38f, h * 0.72f, a * 0.42f, false)
            diagLine(w * 1.05f, h * 0.88f, w * 0.62f, h * 0.72f, a * 0.42f, false)

            // Мягкая виньетка
            val far = max(w, h) * 0.80f
            drawRect(
                brush = Brush.radialGradient(
                    0f to Color.Transparent,
                    (min(w, h) * 0.35f / far).coerceIn(0.1f, 0.7f) to Color.Transparent,
                    1f to if (dark) Color.Black.copy(alpha = 0.45f) else Color(0x0F78461E),
                    center = Offset(w * 0.5f, h * 0.45f),
                    radius = far
                )
            )
        }

        DesignStyle.SOFT -> {
            // 1-в-1 с DesignBackdrop.kt (buildSoft)
            val dark = warp.isDark
            val c1 = warp.neonA
            val c2 = warp.partner
            val k = if (dark) 0.32f else 1f
            drawRect(
                brush = Brush.linearGradient(
                    0f to warp.bg1,
                    0.5f to warp.bg0,
                    1f to warp.bg1,
                    start = Offset.Zero,
                    end = Offset(w * 0.3f, h)
                )
            )
            fun softBlob(cx: Float, cy: Float, r: Float, col: Color, alpha: Float) {
                drawCircle(
                    brush = Brush.radialGradient(
                        0f to col.copy(alpha = alpha),
                        0.55f to col.copy(alpha = alpha * 0.45f),
                        1f to Color.Transparent,
                        center = Offset(cx, cy),
                        radius = r
                    ),
                    center = Offset(cx, cy),
                    radius = r
                )
            }
            softBlob(w * 0.12f, h * 0.12f, max(w, h) * 0.55f, c1, 0.48f * k)
            softBlob(w * 0.94f, h * 0.24f, max(w, h) * 0.48f, c2, 0.42f * k)
            softBlob(w * 0.50f, h * 0.36f, max(w, h) * 0.42f, c1, 0.24f * k)
            softBlob(w * 0.08f, h * 0.84f, max(w, h) * 0.48f, c2, 0.30f * k)

            // Две плавные синусоидальные волны у низа экрана
            fun drawWave(y0: Float, amp: Float, col: Color, alpha: Float, ph: Float) {
                val p = Path().apply {
                    moveTo(0f, h)
                    var x = 0f
                    val step = 8f * d
                    while (x <= w + step) {
                        val xx = min(x, w)
                        val y = y0 +
                            sin((xx / w) * PI.toFloat() * 2f + ph) * amp +
                            sin((xx / w) * PI.toFloat() * 5f + ph * 2f) * amp * 0.25f
                        lineTo(xx, y)
                        x += step
                    }
                    lineTo(w, h)
                    close()
                }
                drawPath(
                    path = p,
                    brush = Brush.verticalGradient(
                        colors = listOf(col.copy(alpha = alpha), col.copy(alpha = alpha * 0.2f)),
                        startY = y0 - amp,
                        endY = h
                    )
                )
            }
            drawWave(h * 0.86f, 14f * d, c1, 0.30f * k, 0.6f)
            drawWave(h * 0.90f, 12f * d, c2, 0.26f * k, 2.4f)

            // 9 тихих кружков и колец с постоянным зерном
            val rnd = java.util.Random(7L)
            repeat(9) {
                val x = rnd.nextFloat() * w
                val y = rnd.nextFloat() * h * 0.80f
                val r = (3f + rnd.nextFloat() * 9f) * d
                val col = if (rnd.nextFloat() < 0.5f) c1 else c2
                val alpha = (if (dark) 0.16f else 0.45f) * (0.5f + rnd.nextFloat() * 0.5f)
                drawCircle(color = col.copy(alpha = alpha), radius = r, center = Offset(x, y))
                if (rnd.nextFloat() < 0.4f) {
                    drawCircle(
                        color = col.copy(alpha = if (dark) 0.22f else 0.55f),
                        radius = r + (5f + rnd.nextFloat() * 6f) * d,
                        center = Offset(x, y),
                        style = Stroke(width = 1.1f * d)
                    )
                }
            }
        }

        DesignStyle.GLASS -> {
            // 1-в-1 с DesignBackdrop.kt (buildGlass)
            val dark = warp.isDark
            val c1 = warp.neonA
            val c2 = warp.neonB
            val k = if (dark) 1f else 0.62f
            drawRect(
                brush = Brush.verticalGradient(
                    0f to warp.bg1,
                    0.5f to warp.bg0,
                    1f to warp.bg1
                )
            )
            fun neonBlob(cx: Float, cy: Float, r: Float, col: Color, alpha: Float) {
                drawCircle(
                    brush = Brush.radialGradient(
                        0f to col.copy(alpha = alpha),
                        0.55f to col.copy(alpha = alpha * 0.45f),
                        1f to Color.Transparent,
                        center = Offset(cx, cy),
                        radius = r
                    ),
                    center = Offset(cx, cy),
                    radius = r
                )
            }
            neonBlob(w * 0.08f, h * 0.18f, max(w, h) * 0.56f, c1, 0.36f * k)
            neonBlob(w * 0.96f, h * 0.42f, max(w, h) * 0.54f, c2, 0.34f * k)
            neonBlob(w * 0.20f, h * 0.92f, max(w, h) * 0.46f, c2, 0.20f * k)
            neonBlob(w * 0.92f, h * 0.78f, max(w, h) * 0.36f, c1, 0.15f * k)

            // Тонкая сетка точек
            val step = 24f * d
            val dotColor = if (dark) Color.White.copy(alpha = 0.055f) else Color(0xFF1E285A).copy(alpha = 0.06f)
            val dotSize = max(1f, 1.3f * d)
            var gy = step * 0.5f
            while (gy < h) {
                var gx = step * 0.5f
                while (gx < w) {
                    drawRect(color = dotColor, topLeft = Offset(gx, gy), size = Size(dotSize, dotSize))
                    gx += step
                }
                gy += step
            }

            // Перспективная неоновая сетка у низа (тёмная тема)
            if (dark) {
                val top = h * 0.80f
                val vx = w / 2f
                val gridBrush = Brush.verticalGradient(
                    colors = listOf(Color.Transparent, c2.copy(alpha = 0.22f)),
                    startY = top,
                    endY = h
                )
                val p = Path()
                for (i in -10..10) {
                    p.moveTo(vx + i * 16f * d, top)
                    p.lineTo(vx + i * 82f * d, h)
                }
                for (j in 1 until 8) {
                    val y = top + (h - top) * (j / 8f).pow(1.8f)
                    p.moveTo(0f, y)
                    p.lineTo(w, y)
                }
                drawPath(path = p, brush = gridBrush, style = Stroke(width = 1f * d))
            }

            // Виньетка
            val far = max(w, h) * 0.80f
            drawRect(
                brush = Brush.radialGradient(
                    0f to Color.Transparent,
                    (min(w, h) * 0.35f / far).coerceIn(0.1f, 0.7f) to Color.Transparent,
                    1f to if (dark) Color.Black.copy(alpha = 0.50f) else Color(0x0F28326E),
                    center = Offset(w * 0.5f, h * 0.45f),
                    radius = far
                )
            )
        }
    }
}


/** Ключ кэша карты: кварталы зависят только от палитры, темы и наличия второго выхода. */
private fun mapCacheKey(warp: WarpSemanticColors): Any {
    var key = warp.designStyle.hashCode()
    key = 31 * key + warp.isDark.hashCode()
    key = 31 * key + warp.mapBg.hashCode()
    key = 31 * key + warp.mapBlock.hashCode()
    key = 31 * key + warp.mapRoad.hashCode()
    key = 31 * key + warp.neonA.hashCode()
    return key
}

private fun mapHousePalette(warp: WarpSemanticColors): List<Color> {
    val custom = warp.designStyle == DesignStyle.SOFT || warp.designStyle == DesignStyle.GLASS
    return when {
        custom -> listOf(
            warp.mapBlock,
            blendColor(warp.mapBlock, Color.White, 0.12f),
            blendColor(warp.mapBlock, Color.Black, 0.10f),
            blendColor(warp.mapBlock, Color.White, 0.20f)
        )
        warp.isDark -> listOf(Color(0xFF2B1D13), Color(0xFF33220F), Color(0xFF3D2914), Color(0xFF241912), Color(0xFF4A2F15))
        else -> listOf(Color(0xFFE3CBB2), Color(0xFFDCC1A6), Color(0xFFEAD6C1), Color(0xFFD6B796), Color(0xFFF0DFCC))
    }
}

private fun mapRoadColor(warp: WarpSemanticColors): Color {
    val custom = warp.designStyle == DesignStyle.SOFT || warp.designStyle == DesignStyle.GLASS
    return if (custom) warp.mapRoad
    else if (warp.isDark) Color(0xFF786455).copy(alpha = 0.24f)
    else Color.White.copy(alpha = 0.90f)
}

/** Статичная часть карты маршрута: повёрнутые кварталы-дома, сетка улиц и диагональный проспект. */
private fun DrawScope.drawMapBase(warp: WarpSemanticColors) {
    val w = size.width
    val h = size.height
    if (w <= 0f || h <= 0f) return
    val d = density
    val dark = warp.isDark
    val angleDeg = Math.toDegrees(-0.14f.toDouble()).toFloat()
    // 1. Повёрнутые кварталы-дома и сетка улиц (зерно 1126L, 1-в-1 с RouteMapView)
    val rnd = java.util.Random(1126L)
    val cell = 44f * d
    val housePalette = mapHousePalette(warp)
    rotate(degrees = angleDeg, pivot = Offset(w / 2f, h / 2f)) {
        val pad = 64f * d
        var gx = -pad
        val xs = mutableListOf<Float>()
        while (gx < w + pad) { xs += gx; gx += cell }
        var gy = -pad
        val ys = mutableListOf<Float>()
        while (gy < h + pad) { ys += gy; gy += cell }

        val inset = 4f * d
        for (i in 0 until xs.size - 1) {
            for (j in 0 until ys.size - 1) {
                val bx = xs[i] + inset
                val by = ys[j] + inset
                val bw = cell - 2f * inset
                val bh = cell - 2f * inset
                var hy = by
                while (hy < by + bh - 3f * d) {
                    var hx = bx
                    while (hx < bx + bw - 3f * d) {
                        if (rnd.nextFloat() >= 0.24f) {
                            val hw = (4f + rnd.nextFloat() * 7f) * d
                            val hh = (3.5f + rnd.nextFloat() * 5.5f) * d
                            val col = housePalette[rnd.nextInt(housePalette.size)]
                            drawRect(
                                color = col.copy(alpha = if (dark) 0.65f else 0.72f),
                                topLeft = Offset(hx, hy),
                                size = Size(min(hw, bx + bw - hx), min(hh, by + bh - hy))
                            )
                        }
                        hx += (7f + rnd.nextFloat() * 6f) * d
                    }
                    hy += (6.5f + rnd.nextFloat() * 5f) * d
                }
            }
        }

        val roadMain = mapRoadColor(warp)
        val roadSub = roadMain.copy(alpha = roadMain.alpha * 0.55f)
        for (x in xs) {
            drawLine(color = roadMain, start = Offset(x, -pad), end = Offset(x, h + pad), strokeWidth = 2.2f * d)
            drawLine(color = roadSub, start = Offset(x + cell / 2f, -pad), end = Offset(x + cell / 2f, h + pad), strokeWidth = 1f * d)
        }
        for (y in ys) {
            drawLine(color = roadMain, start = Offset(-pad, y), end = Offset(w + pad, y), strokeWidth = 2.2f * d)
            drawLine(color = roadSub, start = Offset(-pad, y + cell / 2f), end = Offset(w + pad, y + cell / 2f), strokeWidth = 1f * d)
        }
        // Диагональный проспект
        drawLine(
            color = roadMain.copy(alpha = (roadMain.alpha * 1.15f).coerceAtMost(1f)),
            start = Offset(-pad, h + pad * 0.2f),
            end = Offset(w + pad, -pad * 0.2f),
            strokeWidth = 3f * d
        )
    }
}

/** Предрассчитанная геометрия «микросхемы» и щита для дизайна Премиум (зерно 20261126L, 1-в-1 с PremiumOrb.kt). */
private class PremiumCircuitGeometry(
    val traces: Array<Path>,
    val traceEnds: Path,
    val chips: Path,
    val bars: Path,
    val shield: Path,
    val ticks: FloatArray,
    val traceA: FloatArray,
    val traceA2: FloatArray,
    val traceRm: FloatArray,
    val traceRe: FloatArray,
    val traceBase: Float
) {
    companion object {
        const val TICKS = 96
        const val TRACES = 64
        const val PULSES = 9

        fun build(w: Float, h: Float): PremiumCircuitGeometry {
            val size = min(w, h)
            val cx = w / 2f
            val cy = h / 2f
            val outer = size / 2f
            val r0 = outer * 0.79f
            val r1 = outer * 0.725f
            val u = size / 318f

            // Контур щита (CubicBezier 1-в-1 с PremiumOrb.kt)
            val shield = Path().apply {
                val sw = r1 * 1.5f / 2f
                val sh = r1 * 1.62f / 2f
                val sy = cy - r1 * 0.03f
                fun x(k: Float) = cx + k * sw
                fun y(k: Float) = sy + k * sh
                moveTo(x(0f), y(-1f))
                cubicTo(x(0.3f), y(-0.83f), x(0.62f), y(-0.79f), x(0.92f), y(-0.78f))
                cubicTo(x(0.95f), y(-0.18f), x(0.86f), y(0.3f), x(0.55f), y(0.62f))
                cubicTo(x(0.37f), y(0.81f), x(0.17f), y(0.9f), x(0f), y(1f))
                cubicTo(x(-0.17f), y(0.9f), x(-0.37f), y(0.81f), x(-0.55f), y(0.62f))
                cubicTo(x(-0.86f), y(0.3f), x(-0.95f), y(-0.18f), x(-0.92f), y(-0.78f))
                cubicTo(x(-0.62f), y(-0.79f), x(-0.3f), y(-0.83f), x(0f), y(-1f))
                close()
            }

            // 96 рисок внутренней шкалы
            val ticks = FloatArray(TICKS * 4)
            val rt = r0 - 10f * u
            for (i in 0 until TICKS) {
                val a = Math.toRadians(-90.0 + i * 360.0 / TICKS)
                val len = (if (i % 8 == 0) 7f else 4f) * u
                ticks[i * 4] = cx + rt * cos(a).toFloat()
                ticks[i * 4 + 1] = cy + rt * sin(a).toFloat()
                ticks[i * 4 + 2] = cx + (rt - len) * cos(a).toFloat()
                ticks[i * 4 + 3] = cy + (rt - len) * sin(a).toFloat()
            }

            // 64 дорожки микросхемы с дуговыми изломами, площадки, 16 чипов, 5 групп полос
            val rnd = java.util.Random(20261126L)
            val traces = Array(3) { Path() }
            val traceEnds = Path()
            val chips = Path()
            val bars = Path()
            val traceBase = r0 + 9f * u
            val span = (outer - traceBase - 3f * u).coerceAtLeast(4f)
            val traceA = FloatArray(TRACES)
            val traceA2 = FloatArray(TRACES)
            val traceRm = FloatArray(TRACES)
            val traceRe = FloatArray(TRACES)

            for (i in 0 until TRACES) {
                val a = (i.toFloat() / TRACES) * TAU_F + (rnd.nextFloat() - 0.5f) * (TAU_F / TRACES) * 0.7f
                val len = span * (0.28f + rnd.nextFloat() * 0.7f)
                val mid = 0.32f + rnd.nextFloat() * 0.3f
                val bend = if (rnd.nextFloat() < 0.45f) (if (rnd.nextBoolean()) -1f else 1f) * (0.03f + rnd.nextFloat() * 0.06f) else 0f
                val a2 = a + bend
                val rm = traceBase + len * mid
                val re = traceBase + len
                traceA[i] = a; traceA2[i] = a2; traceRm[i] = rm; traceRe[i] = re
                val p = traces[i % 3]
                p.moveTo(cx + traceBase * cos(a), cy + traceBase * sin(a))
                p.lineTo(cx + rm * cos(a), cy + rm * sin(a))
                if (bend != 0f) {
                    p.arcTo(
                        rect = Rect(cx - rm, cy - rm, cx + rm, cy + rm),
                        startAngleDegrees = Math.toDegrees(a.toDouble()).toFloat(),
                        sweepAngleDegrees = Math.toDegrees(bend.toDouble()).toFloat(),
                        forceMoveTo = false
                    )
                }
                p.lineTo(cx + re * cos(a2), cy + re * sin(a2))
                val ex = cx + re * cos(a2)
                val ey = cy + re * sin(a2)
                when {
                    rnd.nextFloat() < 0.3f -> traceEnds.addRect(Rect(ex - 1.7f * u, ey - 1.7f * u, ex + 1.7f * u, ey + 1.7f * u))
                    rnd.nextFloat() < 0.45f -> traceEnds.addOval(Rect(ex - 1.8f * u, ey - 1.8f * u, ex + 1.8f * u, ey + 1.8f * u))
                }
            }
            repeat(16) {
                val a = rnd.nextFloat() * TAU_F
                val r = traceBase + span * (0.55f + rnd.nextFloat() * 0.4f)
                val s = (2.2f + rnd.nextFloat() * 4f) * u / 2f
                val x = cx + r * cos(a)
                val y = cy + r * sin(a)
                chips.addRect(Rect(x - s, y - s, x + s, y + s))
            }
            repeat(5) {
                val a0 = rnd.nextFloat() * TAU_F
                val n = 4 + rnd.nextInt(5)
                val r = traceBase + span * (0.25f + rnd.nextFloat() * 0.4f)
                for (j in 0 until n) {
                    val a = a0 + j * 0.022f
                    bars.moveTo(cx + r * cos(a), cy + r * sin(a))
                    bars.lineTo(cx + (r + 9f * u) * cos(a), cy + (r + 9f * u) * sin(a))
                }
            }
            return PremiumCircuitGeometry(traces, traceEnds, chips, bars, shield, ticks, traceA, traceA2, traceRm, traceRe, traceBase)
        }
    }
}

private fun DrawScope.drawGlowDot(cx: Float, cy: Float, r: Float, glow: Color, core: Color) {
    drawCircle(color = glow.copy(alpha = 0.32f), radius = r * 2.2f, center = Offset(cx, cy))
    drawCircle(color = glow.copy(alpha = 0.58f), radius = r * 1.45f, center = Offset(cx, cy))
    drawCircle(color = core, radius = r, center = Offset(cx, cy))
}

/**
 * Главная кнопка включения/подбора — 1-в-1 с Android `PowerOrbView` + `PremiumOrbPainter` +
 * `SoftOrbPainter` + `GlassOrbPainter` (v1.10.51-beta3):
 *  • анимируется при подборе, подключении и 1,5 с вспышке «подключено», после чего спокойно замирает (0 % CPU).
 */
@Composable
fun HeroPowerRing(
    phase: TunnelPhase,
    hasConfig: Boolean,
    enabled: Boolean,
    ringSize: Dp = 196.dp,
    scanProgress: Float = -1f,
    onClick: () -> Unit
) {
    val warp = LocalWarpColors.current
    val motion = LocalVisualMotion.current
    // «Меньше движения»: вращение и пульсация выключаются, остаётся статичный кадр кольца.
    val animate = !motion.reduceAnimations
    val windowFocused = LocalWindowFocused.current

    // Плавный переход прогресса подбора (300 мс, 1-в-1 с PowerOrbView)
    val smoothProgress by animateFloatAsState(
        targetValue = if (phase == TunnelPhase.SCANNING) scanProgress.coerceIn(0f, 1f) else 0f,
        animationSpec = tween(durationMillis = 300),
        label = "scanProgress"
    )

    // Фиксируем момент перехода в CONNECTED для 1500 мс вспышки, после чего анимация замирает!
    var prevPhase by remember { mutableStateOf(phase) }
    var flashStartMs by remember { mutableStateOf(0L) }
    LaunchedEffect(phase) {
        if (phase == TunnelPhase.CONNECTED && prevPhase != TunnelPhase.CONNECTED) {
            flashStartMs = System.nanoTime() / 1_000_000L
        } else if (phase != TunnelPhase.CONNECTED) {
            flashStartMs = 0L
        }
        prevPhase = phase
    }

    // Кадровый цикл: только во время SCANNING / CONNECTING / RECONNECTING и 1500 мс вспышки CONNECTED,
    // только при видимом окне (в трее кадры не нужны) и только если не включён «Лёгкий режим».
    var frameNowMs by remember { mutableStateOf(System.nanoTime() / 1_000_000L) }
    val needsLoop = animate && windowFocused && (
        phase == TunnelPhase.SCANNING ||
            phase == TunnelPhase.CONNECTING ||
            phase == TunnelPhase.RECONNECTING ||
            (phase == TunnelPhase.CONNECTED && flashStartMs > 0L)
        )

    LaunchedEffect(needsLoop, phase, flashStartMs) {
        if (!needsLoop) return@LaunchedEffect
        // Ограничиваем частоту вращения до ~30 кадров/с: на встроенной графике это вдвое меньше работы
        // для Skia и ровнее кадры, а по внешнему виду вращение неотличимо. Вспышку ведём 60 fps.
        val flash = phase == TunnelPhase.CONNECTED && flashStartMs > 0L
        val frameStepMs = if (flash) 8L else FRAME_THROTTLE_MS
        // Только монотонные часы: если сдвинуть frameNowMs назад (System.nanoTime), вспышка
        // «уходила» в минус и считалась завершённой.
        val startedAtMs = System.nanoTime() / 1_000_000L
        var lastFrame = 0L
        while (true) {
            var elapsedMs = 0L
            withFrameMillis { frameTimeMs ->
                if (lastFrame == 0L || frameTimeMs - lastFrame >= frameStepMs) {
                    lastFrame = frameTimeMs
                    elapsedMs = frameTimeMs - startedAtMs
                    frameNowMs = frameTimeMs
                }
            }
            if (phase == TunnelPhase.CONNECTED && flashStartMs > 0L && elapsedMs >= FLASH_MS + 40L) {
                flashStartMs = 0L
                break
            }
        }
    }

    // В «лёгком режиме» фиксируем фазу вращения: кадр статичный, рекомпозиций нет вообще.
    val tSec = if (animate) (frameNowMs % 3_600_000L) / 1000f else 0f
    val flashK = if (phase == TunnelPhase.CONNECTED && flashStartMs > 0L) {
        ((frameNowMs - flashStartMs) / FLASH_MS.toFloat()).coerceIn(0f, 1f)
    } else 1f
    val flashing = phase == TunnelPhase.CONNECTED && flashK < 1f
    val scanning = phase == TunnelPhase.SCANNING
    val connecting = phase == TunnelPhase.CONNECTING || phase == TunnelPhase.RECONNECTING
    val isOn = phase == TunnelPhase.CONNECTED
    val isError = phase == TunnelPhase.ERROR

    // Геометрия «микросхемы» строится при изменении размера в remember, а не внутри draw-скопа:
    // запись в состояние из отрисовки вызывала лишнюю рекомпозицию прямо посреди кадра.
    val density = LocalDensity.current
    val ringPx = with(density) { ringSize.toPx() }
    val premGeo = remember(ringPx, warp.designStyle) {
        if (ringPx > 0f && warp.designStyle == DesignStyle.PREMIUM) PremiumCircuitGeometry.build(ringPx, ringPx) else null
    }
    val shieldBitmap = rememberFoxShieldBitmap()

    Box(
        modifier = Modifier
            .size(ringSize)
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            val minDim = min(w, h)
            if (minDim <= 0f) return@Canvas
            val cx = w / 2f
            val cy = h / 2f
            val outer = minDim / 2f
            val u = minDim / 318f
            val dark = warp.isDark

            when (warp.designStyle) {
                DesignStyle.PREMIUM -> {
                    val geo = premGeo ?: return@Canvas
                    val r0 = outer * 0.79f
                    val r1 = outer * 0.725f
                    val acc = warp.neonA
                    val accLight = warp.neonB
                    val accDeep = blendColor(acc, Color.Black, 0.25f)
                    val err = warp.error
                    val core = Color(0xFFFFF4E6)
                    val main = if (isError) err else acc
                    val arcTopLeft = Offset(cx - r0, cy - r0)
                    val arcSize = Size(r0 * 2f, r0 * 2f)

                    // 1. Внешний ореол
                    var haloAlpha = when {
                        scanning -> 0.24f
                        isOn -> 0.42f
                        isError -> 0.30f
                        connecting -> 0.24f + 0.12f * sin(tSec * 2.8f)
                        else -> 0.08f
                    }
                    if (flashing) haloAlpha += 0.38f * (1f - easeOutCubic(flashK))
                    if (!dark) haloAlpha *= 0.65f
                    val inner = r1 * 0.96f
                    val p0 = (inner / outer).coerceIn(0.05f, 0.9f)
                    val p1 = ((inner + 0.22f * (outer - inner)) / outer).coerceIn(p0 + 0.01f, 0.95f)
                    val p2 = ((inner + 0.55f * (outer - inner)) / outer).coerceIn(p1 + 0.01f, 0.99f)
                    drawCircle(
                        brush = Brush.radialGradient(
                            0f to Color.Transparent,
                            p0 to Color.Transparent,
                            p1 to main.copy(alpha = haloAlpha.coerceIn(0f, 1f)),
                            p2 to main.copy(alpha = (haloAlpha * 0.32f).coerceIn(0f, 1f)),
                            1f to Color.Transparent,
                            center = Offset(cx, cy),
                            radius = outer
                        ),
                        center = Offset(cx, cy),
                        radius = outer
                    )

                    // 2. Подбор: луч-радар + вращающаяся «микросхема» с 9 бегущими импульсами
                    if (scanning) {
                        val k = if (dark) 1f else 0.85f
                        rotate(degrees = (tSec * 360f / 2.4f) % 360f, pivot = Offset(cx, cy)) {
                            val innerRad = r0 + 3f * u
                            val sw = (outer - innerRad).coerceAtLeast(1f)
                            drawCircle(
                                brush = Brush.sweepGradient(
                                    0f to Color.Transparent,
                                    0.84f to Color.Transparent,
                                    1f to acc.copy(alpha = if (dark) 0.24f else 0.14f),
                                    center = Offset(cx, cy)
                                ),
                                radius = (outer + innerRad) / 2f,
                                center = Offset(cx, cy),
                                style = Stroke(width = sw)
                            )
                        }
                        rotate(degrees = (tSec * 360f / 26f) % 360f, pivot = Offset(cx, cy)) {
                            val alphas = floatArrayOf(0.22f, 0.36f, 0.50f)
                            geo.traces.forEachIndexed { idx, path ->
                                drawPath(
                                    path = path,
                                    color = acc.copy(alpha = alphas[idx] * k),
                                    style = Stroke(width = (if (idx == 2) 1.6f else 1f) * u)
                                )
                            }
                            drawPath(path = geo.traceEnds, color = acc.copy(alpha = 0.60f * k))
                            drawPath(path = geo.chips, color = acc.copy(alpha = 0.40f * k))
                            drawPath(path = geo.bars, color = accLight.copy(alpha = 0.45f * k), style = Stroke(width = 1.4f * u))
                            // 9 импульсов бегут по дорожкам от кольца наружу
                            for (i in 0 until PremiumCircuitGeometry.PULSES) {
                                val cyc = tSec * 0.75f + i.toFloat() / PremiumCircuitGeometry.PULSES
                                val idx = ((cyc.toInt() * 11 + i * 17) % PremiumCircuitGeometry.TRACES + PremiumCircuitGeometry.TRACES) % PremiumCircuitGeometry.TRACES
                                val q = cyc - cyc.toInt()
                                val a = geo.traceA[idx]
                                val a2 = geo.traceA2[idx]
                                val rm = geo.traceRm[idx]
                                val re = geo.traceRe[idx]
                                val l1 = rm - geo.traceBase
                                val l2 = abs(a2 - a) * rm
                                val l3 = re - rm
                                val dist = q * (l1 + l2 + l3)
                                val px: Float
                                val py: Float
                                when {
                                    dist <= l1 -> {
                                        val rr = geo.traceBase + dist
                                        px = cx + rr * cos(a); py = cy + rr * sin(a)
                                    }
                                    dist <= l1 + l2 -> {
                                        val ang = a + (a2 - a) * ((dist - l1) / (if (l2 > 0f) l2 else 1f))
                                        px = cx + rm * cos(ang); py = cy + rm * sin(ang)
                                    }
                                    else -> {
                                        val rr = rm + (dist - l1 - l2)
                                        px = cx + rr * cos(a2); py = cy + rr * sin(a2)
                                    }
                                }
                                val fade = 1f - q
                                drawCircle(color = acc.copy(alpha = 0.35f * fade), radius = 4.5f * u, center = Offset(px, py))
                                drawCircle(color = (if (dark) core else accLight).copy(alpha = 0.95f * fade), radius = 2.1f * u, center = Offset(px, py))
                            }
                        }
                    }

                    // 3. Внутренний диск
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.discA, warp.discB),
                            center = Offset(cx, cy - r1 * 0.35f),
                            radius = r1 * 1.05f
                        ),
                        radius = r1,
                        center = Offset(cx, cy)
                    )

                    // 4. Контур щита внутри диска + вспышка при подключении
                    var sa = when {
                        scanning -> 0.08f
                        isOn -> 0.16f
                        connecting || isError -> 0.10f
                        else -> 0.06f
                    }
                    if (!dark) sa *= 1.25f
                    var sw = 1.6f * u
                    var glow = 0f
                    if (flashing) {
                        val f = if (flashK < 0.2f) easeOutCubic(flashK / 0.2f) else 1f - easeOutCubic((flashK - 0.2f) / 0.8f)
                        sa += (0.95f - sa) * f
                        sw = (1.6f + 1.4f * f) * u
                        glow = f
                    }
                    if (isOn || flashing) {
                        val fillAlpha = (if (dark) 0.06f else 0.04f) + if (flashing) 0.11f * (1f - flashK) else 0f
                        drawPath(
                            path = geo.shield,
                            brush = Brush.verticalGradient(
                                colors = listOf(acc.copy(alpha = fillAlpha), Color.Transparent),
                                startY = cy - r1,
                                endY = cy + r1
                            )
                        )
                    }
                    val shieldColor = if (isError) err else accLight
                    if (glow > 0f) {
                        drawPath(path = geo.shield, color = acc.copy(alpha = 0.16f * glow), style = Stroke(width = 12f * u * glow + sw))
                        drawPath(path = geo.shield, color = acc.copy(alpha = 0.32f * glow), style = Stroke(width = 6f * u * glow + sw))
                    }
                    drawPath(path = geo.shield, color = shieldColor.copy(alpha = sa.coerceIn(0f, 1f)), style = Stroke(width = sw))

                    // 5. Кольцо по фазе
                    when {
                        scanning -> {
                            drawCircle(color = main.copy(alpha = 0.17f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 4f * u))
                            val p = smoothProgress.coerceIn(0f, 1f)
                            val lit = (p * PremiumCircuitGeometry.TICKS).toInt().coerceIn(0, PremiumCircuitGeometry.TICKS)
                            for (i in 0 until PremiumCircuitGeometry.TICKS) {
                                val col = if (i < lit) accLight.copy(alpha = 0.85f) else acc.copy(alpha = 0.22f)
                                drawLine(
                                    color = col,
                                    start = Offset(geo.ticks[i * 4], geo.ticks[i * 4 + 1]),
                                    end = Offset(geo.ticks[i * 4 + 2], geo.ticks[i * 4 + 3]),
                                    strokeWidth = 1.2f * u
                                )
                            }
                            if (p > 0.002f) {
                                val sweep = 360f * p
                                drawArc(color = acc.copy(alpha = if (dark) 0.12f else 0.08f), startAngle = -90f, sweepAngle = sweep, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 13f * u, cap = StrokeCap.Round))
                                drawArc(color = acc.copy(alpha = if (dark) 0.26f else 0.16f), startAngle = -90f, sweepAngle = sweep, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 8f * u, cap = StrokeCap.Round))
                                val endStop = p.coerceIn(0.004f, 0.996f)
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawArc(
                                        brush = Brush.sweepGradient(
                                            0f to accDeep,
                                            endStop to accLight,
                                            (endStop + 0.002f).coerceAtMost(1f) to accDeep,
                                            1f to accDeep,
                                            center = Offset(cx, cy)
                                        ),
                                        startAngle = 0f,
                                        sweepAngle = sweep,
                                        useCenter = false,
                                        topLeft = arcTopLeft,
                                        size = arcSize,
                                        style = Stroke(width = 5f * u, cap = StrokeCap.Round)
                                    )
                                }
                                val ang = Math.toRadians((-90f + sweep).toDouble())
                                drawGlowDot(cx + r0 * cos(ang).toFloat(), cy + r0 * sin(ang).toFloat(), 4.6f * u, acc, core)
                            }
                        }

                        connecting -> {
                            drawCircle(color = main.copy(alpha = 0.20f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 4f * u))
                            val cometDeg = 126f
                            val head = (-90f + tSec * 360f / 1.25f) % 360f
                            rotate(degrees = head - cometDeg, pivot = Offset(cx, cy)) {
                                val cometBrush = Brush.sweepGradient(
                                    0f to Color.Transparent,
                                    (cometDeg / 720f) to accDeep.copy(alpha = 0.6f),
                                    (cometDeg / 360f) to accLight,
                                    (cometDeg / 360f + 0.002f) to Color.Transparent,
                                    1f to Color.Transparent,
                                    center = Offset(cx, cy)
                                )
                                drawArc(brush = cometBrush, startAngle = 0f, sweepAngle = cometDeg, useCenter = false, topLeft = arcTopLeft, size = arcSize, alpha = if (dark) 0.28f else 0.18f, style = Stroke(width = 12f * u, cap = StrokeCap.Round))
                                drawArc(brush = cometBrush, startAngle = 0f, sweepAngle = cometDeg, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 5.5f * u, cap = StrokeCap.Round))
                            }
                            val ang = Math.toRadians(head.toDouble())
                            drawGlowDot(cx + r0 * cos(ang).toFloat(), cy + r0 * sin(ang).toFloat(), 4f * u, acc, core)
                        }

                        isOn || isError -> {
                            drawCircle(color = main.copy(alpha = if (dark) 0.12f else 0.08f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 14f * u))
                            drawCircle(color = main.copy(alpha = if (dark) 0.30f else 0.18f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 8.5f * u))
                            if (isOn) {
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawCircle(
                                        brush = Brush.sweepGradient(
                                            0f to accLight, 0.18f to acc, 0.32f to accLight,
                                            0.5f to accDeep, 0.7f to acc, 0.86f to accLight, 1f to accLight,
                                            center = Offset(cx, cy)
                                        ),
                                        radius = r0,
                                        center = Offset(cx, cy),
                                        style = Stroke(width = 4.8f * u)
                                    )
                                }
                            } else {
                                drawCircle(color = main, radius = r0, center = Offset(cx, cy), style = Stroke(width = 4.8f * u))
                            }
                            drawCircle(
                                color = (if (isError) err else accLight).copy(alpha = if (dark) 0.60f else 0.80f),
                                radius = r0 - 0.5f * u,
                                center = Offset(cx, cy),
                                style = Stroke(width = 1.1f * u)
                            )
                        }

                        else -> {
                            drawCircle(color = warp.ringOff, radius = r0, center = Offset(cx, cy), style = Stroke(width = 3f * u))
                        }
                    }

                    // 6. Ударная волна от кольца наружу при вспышке
                    if (flashing) {
                        val e = easeOutCubic(flashK)
                        val waveR = r0 + (outer - r0 - 2f * u) * e
                        val baseW = (3f * (1f - e) + 0.6f) * u
                        drawCircle(color = acc.copy(alpha = 0.18f * (1f - e)), radius = waveR, center = Offset(cx, cy), style = Stroke(width = baseW + 6f * u))
                        drawCircle(color = accLight.copy(alpha = 0.75f * (1f - e)), radius = waveR, center = Offset(cx, cy), style = Stroke(width = baseW))
                    }
                }

                DesignStyle.SOFT -> {
                    // 1-в-1 с SoftOrbPainter (OrbPainters.kt)
                    val r0 = outer * 0.75f
                    val r1 = outer * 0.69f
                    val lw = 11f * u
                    val light = warp.neonA
                    val acc = warp.accentOrange
                    val partner = warp.partner
                    val err = warp.error
                    val main = if (isError) err else light
                    val arcTopLeft = Offset(cx - r0, cy - r0)
                    val arcSize = Size(r0 * 2f, r0 * 2f)

                    // 1. Мягкий ореол
                    var halo = when {
                        scanning -> 0.22f
                        isOn -> 0.42f
                        isError -> 0.25f
                        connecting -> 0.20f + 0.10f * sin(tSec * 2.6f)
                        else -> 0f
                    }
                    if (flashing) halo += 0.35f * (1f - easeOutCubic(flashK))
                    if (dark) halo *= 0.7f
                    if (halo > 0f) {
                        val c0 = if (isError) err else light
                        val c1 = if (isOn && !isError) partner else c0
                        val p0 = (r1 / outer).coerceIn(0.1f, 0.85f)
                        val p1 = ((r1 + 0.55f * (outer - r1)) / outer).coerceIn(p0 + 0.02f, 0.98f)
                        drawCircle(
                            brush = Brush.radialGradient(
                                0f to c0.copy(alpha = halo.coerceIn(0f, 1f)),
                                p0 to c0.copy(alpha = halo.coerceIn(0f, 1f)),
                                p1 to c1.copy(alpha = (halo * 0.35f).coerceIn(0f, 1f)),
                                1f to Color.Transparent,
                                center = Offset(cx, cy),
                                radius = outer
                            ),
                            center = Offset(cx, cy),
                            radius = outer
                        )
                    }

                    // 2. Подключение: 2 мягких расходящихся круга
                    if (!scanning && connecting) {
                        for (i in 0 until 2) {
                            val q = ((tSec / 1.8f) + i / 2f) % 1f
                            drawCircle(
                                color = main.copy(alpha = (if (dark) 0.45f else 0.60f) * (1f - q)),
                                radius = r0 + (outer - r0 - 3f * u) * easeOutCubic(q),
                                center = Offset(cx, cy),
                                style = Stroke(width = (6f - 5f * q) * u)
                            )
                        }
                    }

                    // 3. Пуговичный диск с тенью и верхним бликом
                    val shadowColor = if (dark) Color.Black.copy(alpha = 0.45f) else acc.copy(alpha = 0.20f)
                    val sr = r1 + 16f * u
                    drawCircle(
                        brush = Brush.radialGradient(
                            0f to shadowColor,
                            ((r1 * 0.8f) / sr).coerceIn(0.1f, 0.9f) to shadowColor,
                            1f to Color.Transparent,
                            center = Offset(cx, cy + 9f * u),
                            radius = sr
                        ),
                        radius = sr,
                        center = Offset(cx, cy + 9f * u)
                    )
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.discA, warp.discB),
                            center = Offset(cx - r1 * 0.25f, cy - r1 * 0.35f),
                            radius = r1 * 1.3f
                        ),
                        radius = r1,
                        center = Offset(cx, cy)
                    )
                    drawOval(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color.White.copy(alpha = if (dark) 0.07f else 0.90f),
                                Color.Transparent
                            ),
                            startY = cy - r1,
                            endY = cy
                        ),
                        topLeft = Offset(cx - r1 * 0.72f, cy - r1 * 0.88f),
                        size = Size(r1 * 1.44f, r1 * 1.00f)
                    )

                    // 4. Дорожка кольца и состояние
                    drawCircle(
                        color = warp.ringOff.copy(alpha = if (dark) 0.9f else 1f),
                        radius = r0,
                        center = Offset(cx, cy),
                        style = Stroke(width = lw, cap = StrokeCap.Round)
                    )
                    when {
                        scanning -> {
                            val p = smoothProgress.coerceIn(0f, 1f)
                            if (p > 0.002f) {
                                val sweep = 360f * p
                                drawArc(color = light.copy(alpha = if (dark) 0.25f else 0.35f), startAngle = -90f, sweepAngle = sweep, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = lw + 8f * u, cap = StrokeCap.Round))
                                val endStop = p.coerceIn(0.004f, 0.996f)
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawArc(
                                        brush = Brush.sweepGradient(
                                            0f to light, endStop to acc,
                                            (endStop + 0.002f).coerceAtMost(1f) to light, 1f to light,
                                            center = Offset(cx, cy)
                                        ),
                                        startAngle = 0f, sweepAngle = sweep, useCenter = false,
                                        topLeft = arcTopLeft, size = arcSize,
                                        style = Stroke(width = lw, cap = StrokeCap.Round)
                                    )
                                }
                            }
                            // Три пульсирующие точки кружат вокруг кольца
                            val rr = r0 + 19f * u
                            for (i in 0 until 3) {
                                val a = tSec * TAU_F / 3.2f + i * TAU_F / 3f - TAU_F / 4f
                                val pulse = 0.6f + 0.4f * sin(tSec * 3f + i * 2f)
                                val col = if (i == 1) partner else light
                                drawGlowDot(cx + rr * cos(a), cy + rr * sin(a), (3.2f + 1.6f * pulse) * u, col, col.copy(alpha = 0.95f))
                            }
                        }

                        connecting -> {
                            val head = (-90f + tSec * 360f / 1.6f) % 360f
                            val len = 180f * (0.45f + 0.15f * sin(tSec * 2f))
                            rotate(degrees = head - len, pivot = Offset(cx, cy)) {
                                drawArc(
                                    brush = Brush.sweepGradient(
                                        0f to Color.Transparent,
                                        (len / 360f) to acc,
                                        (len / 360f + 0.002f).coerceAtMost(1f) to Color.Transparent,
                                        1f to Color.Transparent,
                                        center = Offset(cx, cy)
                                    ),
                                    startAngle = 0f, sweepAngle = len, useCenter = false,
                                    topLeft = arcTopLeft, size = arcSize,
                                    style = Stroke(width = lw, cap = StrokeCap.Round)
                                )
                            }
                        }

                        isOn || isError -> {
                            drawCircle(color = main.copy(alpha = if (dark) 0.25f else 0.35f), radius = r0, center = Offset(cx, cy), style = Stroke(width = lw + 7f * u))
                            if (isError) {
                                drawCircle(color = err, radius = r0, center = Offset(cx, cy), style = Stroke(width = lw))
                            } else {
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawCircle(
                                        brush = Brush.sweepGradient(
                                            0f to light, 0.35f to partner, 0.65f to blendColor(light, acc, 0.35f), 1f to light,
                                            center = Offset(cx, cy)
                                        ),
                                        radius = r0, center = Offset(cx, cy),
                                        style = Stroke(width = lw)
                                    )
                                }
                            }
                            drawCircle(color = Color.White.copy(alpha = if (dark) 0.22f else 0.55f), radius = r0 - lw * 0.22f, center = Offset(cx, cy), style = Stroke(width = 1.6f * u))
                        }
                    }

                    // 5. Подключилось: распускаются 10 лепестков
                    if (flashing) {
                        val e = easeOutCubic(flashK)
                        for (i in 0 until 10) {
                            val a = i * TAU_F / 10f + e * 0.5f
                            val rr = r0 + (8f + 26f * e) * u
                            val px = cx + rr * cos(a)
                            val py = cy + rr * sin(a)
                            val pw = (9f - 3f * e) * u
                            val ph = (4.5f - 1.5f * e) * u
                            val col = (if (i % 2 == 1) partner else light).copy(alpha = 0.85f * (1f - e))
                            withTransform({
                                translate(px, py)
                                rotate(Math.toDegrees(a.toDouble()).toFloat(), pivot = Offset.Zero)
                            }) {
                                drawOval(color = col, topLeft = Offset(-pw, -ph), size = Size(pw * 2f, ph * 2f))
                            }
                        }
                    }
                }

                DesignStyle.GLASS -> {
                    // 1-в-1 с GlassOrbPainter (OrbPainters.kt)
                    val r0 = outer * 0.78f
                    val r1 = outer * 0.72f
                    val neonA = warp.neonA
                    val neonB = warp.neonB
                    val err = warp.error
                    val aCol = if (isError) err else neonA
                    val bCol = if (isError) err else neonB
                    val arcTopLeft = Offset(cx - r0, cy - r0)
                    val arcSize = Size(r0 * 2f, r0 * 2f)

                    // 1. Два цветных пятна за стеклом
                    var lightVal = when {
                        scanning -> 0.28f
                        isOn -> 0.48f
                        isError -> 0.32f
                        connecting -> 0.30f + 0.08f * sin(tSec * 3.2f)
                        else -> 0.10f
                    }
                    if (flashing) lightVal += 0.35f * (1f - easeOutCubic(flashK))
                    if (!dark) lightVal *= 0.75f
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(aCol.copy(alpha = lightVal.coerceIn(0f, 1f)), Color.Transparent),
                            center = Offset(cx - r1 * 0.38f, cy - r1 * 0.38f),
                            radius = outer * 0.92f
                        ),
                        center = Offset(cx, cy), radius = outer
                    )
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(bCol.copy(alpha = (lightVal * 0.9f).coerceIn(0f, 1f)), Color.Transparent),
                            center = Offset(cx + r1 * 0.38f, cy + r1 * 0.38f),
                            radius = outer * 0.92f
                        ),
                        center = Offset(cx, cy), radius = outer
                    )

                    // 2. Подбор: луч-радар (2с) + 2 встречные пунктирные орбиты
                    if (scanning) {
                        rotate(degrees = (tSec * 360f / 2f) % 360f, pivot = Offset(cx, cy)) {
                            val innerRad = r0 + 4f * u
                            val sw = (outer - innerRad).coerceAtLeast(1f)
                            drawCircle(
                                brush = Brush.sweepGradient(
                                    0f to Color.Transparent,
                                    0.8f to Color.Transparent,
                                    1f to neonA.copy(alpha = if (dark) 0.32f else 0.22f),
                                    center = Offset(cx, cy)
                                ),
                                radius = (outer + innerRad) / 2f,
                                center = Offset(cx, cy),
                                style = Stroke(width = sw)
                            )
                        }
                        rotate(degrees = -(tSec * 360f / 14f) % 360f, pivot = Offset(cx, cy)) {
                            drawCircle(
                                color = bCol.copy(alpha = 0.60f),
                                radius = r0 + 16f * u,
                                center = Offset(cx, cy),
                                style = Stroke(width = 2f * u, pathEffect = PathEffect.dashPathEffect(floatArrayOf(2f * u, 7f * u)))
                            )
                        }
                        rotate(degrees = (tSec * 360f / 6f) % 360f, pivot = Offset(cx, cy)) {
                            drawCircle(
                                color = aCol.copy(alpha = 0.50f),
                                radius = r0 + 26f * u,
                                center = Offset(cx, cy),
                                style = Stroke(width = 1.2f * u, pathEffect = PathEffect.dashPathEffect(floatArrayOf(16f * u, 30f * u)))
                            )
                        }
                    }

                    // 3. Стеклянный диск + градиентный отсвет + диагональный блик (-14.3°) + ободок
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.discA, warp.discB),
                            center = Offset(cx - r1 * 0.3f, cy - r1 * 0.4f),
                            radius = r1 * 1.3f
                        ),
                        radius = r1, center = Offset(cx, cy)
                    )
                    drawCircle(
                        brush = Brush.linearGradient(
                            colors = listOf(
                                neonA.copy(alpha = if (dark) 0.10f else 0.06f),
                                neonB.copy(alpha = if (dark) 0.12f else 0.07f)
                            ),
                            start = Offset(cx - r1, cy - r1),
                            end = Offset(cx + r1, cy + r1)
                        ),
                        radius = r1, center = Offset(cx, cy)
                    )
                    val discClip = Path().apply { addOval(Rect(cx - r1, cy - r1, cx + r1, cy + r1)) }
                    clipPath(discClip) {
                        val hx = cx - r1 * 0.12f
                        val hy = cy - r1 * 0.52f
                        rotate(degrees = -14.3f, pivot = Offset(hx, hy)) {
                            drawOval(
                                brush = Brush.verticalGradient(
                                    colors = listOf(
                                        Color.White.copy(alpha = if (dark) 0.22f else 0.85f),
                                        Color.Transparent
                                    ),
                                    startY = cy - r1,
                                    endY = cy - r1 * 0.1f
                                ),
                                topLeft = Offset(hx - r1 * 0.78f, hy - r1 * 0.44f),
                                size = Size(r1 * 1.56f, r1 * 0.88f)
                            )
                        }
                    }
                    drawCircle(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color.White.copy(alpha = if (dark) 0.45f else 1f),
                                Color.White.copy(alpha = if (dark) 0.06f else 0.30f)
                            ),
                            startY = cy - r1,
                            endY = cy + r1
                        ),
                        radius = r1 - 0.6f * u,
                        center = Offset(cx, cy),
                        style = Stroke(width = 1.3f * u)
                    )

                    // 4. Кольцо
                    drawCircle(color = warp.ringOff, radius = r0, center = Offset(cx, cy), style = Stroke(width = 3f * u))
                    when {
                        scanning -> {
                            val p = smoothProgress.coerceIn(0f, 1f)
                            if (p > 0.002f) {
                                val sweep = 360f * p
                                drawArc(color = aCol.copy(alpha = if (dark) 0.28f else 0.18f), startAngle = -90f, sweepAngle = sweep, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 13f * u, cap = StrokeCap.Round))
                                val endStop = p.coerceIn(0.004f, 0.996f)
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawArc(
                                        brush = Brush.sweepGradient(
                                            0f to aCol, endStop to bCol,
                                            (endStop + 0.002f).coerceAtMost(1f) to aCol, 1f to aCol,
                                            center = Offset(cx, cy)
                                        ),
                                        startAngle = 0f, sweepAngle = sweep, useCenter = false,
                                        topLeft = arcTopLeft, size = arcSize,
                                        style = Stroke(width = 5f * u, cap = StrokeCap.Round)
                                    )
                                }
                                val ang = Math.toRadians((-90f + sweep).toDouble())
                                drawGlowDot(cx + r0 * cos(ang).toFloat(), cy + r0 * sin(ang).toFloat(), 4.2f * u, bCol, Color.White)
                            }
                        }

                        connecting -> {
                            val tail = 99f
                            for (c in 0 until 2) {
                                val col = if (c == 1) neonB else neonA
                                val head = (-90f + tSec * 360f / 1.4f) + c * 180f
                                rotate(degrees = head - tail, pivot = Offset(cx, cy)) {
                                    val cometBrush = Brush.sweepGradient(
                                        0f to Color.Transparent,
                                        (tail / 360f) to col,
                                        (tail / 360f + 0.002f) to Color.Transparent,
                                        1f to Color.Transparent,
                                        center = Offset(cx, cy)
                                    )
                                    drawArc(brush = cometBrush, startAngle = 0f, sweepAngle = tail, useCenter = false, topLeft = arcTopLeft, size = arcSize, alpha = if (dark) 0.31f else 0.22f, style = Stroke(width = 11f * u, cap = StrokeCap.Round))
                                    drawArc(brush = cometBrush, startAngle = 0f, sweepAngle = tail, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 4.4f * u, cap = StrokeCap.Round))
                                }
                                val ang = Math.toRadians(head.toDouble())
                                drawGlowDot(cx + r0 * cos(ang).toFloat(), cy + r0 * sin(ang).toFloat(), 3.6f * u, col, Color.White)
                            }
                        }

                        isOn || isError -> {
                            drawCircle(color = aCol.copy(alpha = if (dark) 0.10f else 0.08f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 14f * u))
                            drawArc(color = aCol.copy(alpha = if (dark) 0.35f else 0.22f), startAngle = -90f, sweepAngle = 180f, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 9f * u, cap = StrokeCap.Round))
                            drawArc(color = bCol.copy(alpha = if (dark) 0.35f else 0.22f), startAngle = 90f, sweepAngle = 180f, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 9f * u, cap = StrokeCap.Round))
                            if (isError) {
                                drawCircle(color = err, radius = r0, center = Offset(cx, cy), style = Stroke(width = 5f * u))
                            } else {
                                rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                    drawCircle(
                                        brush = Brush.sweepGradient(0f to neonA, 0.5f to neonB, 1f to neonA, center = Offset(cx, cy)),
                                        radius = r0, center = Offset(cx, cy),
                                        style = Stroke(width = 5f * u)
                                    )
                                }
                            }
                            drawCircle(color = Color.White.copy(alpha = if (dark) 0.55f else 0.80f), radius = r0 - 0.4f * u, center = Offset(cx, cy), style = Stroke(width = 1.2f * u))
                            // Белый блик пробегает по кольцу при вспышке
                            if (flashing) {
                                val head = -90f + easeOutCubic(flashK) * 360f
                                val len = 50f
                                val k = 1f - flashK
                                rotate(degrees = head - len, pivot = Offset(cx, cy)) {
                                    val shineBrush = Brush.sweepGradient(
                                        0f to Color.Transparent,
                                        (len / 360f) to Color.White.copy(alpha = 0.95f * k),
                                        (len / 360f + 0.002f) to Color.Transparent,
                                        1f to Color.Transparent,
                                        center = Offset(cx, cy)
                                    )
                                    drawArc(brush = shineBrush, startAngle = 0f, sweepAngle = len, useCenter = false, topLeft = arcTopLeft, size = arcSize, alpha = 0.35f, style = Stroke(width = 14f * u, cap = StrokeCap.Round))
                                    drawArc(brush = shineBrush, startAngle = 0f, sweepAngle = len, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 6f * u, cap = StrokeCap.Round))
                                }
                            }
                        }

                        else -> {
                            rotate(degrees = -90f, pivot = Offset(cx, cy)) {
                                drawCircle(
                                    brush = Brush.sweepGradient(0f to neonA, 0.5f to neonB, 1f to neonA, center = Offset(cx, cy)),
                                    radius = r0, center = Offset(cx, cy),
                                    alpha = if (dark) 0.28f else 0.35f,
                                    style = Stroke(width = 2f * u)
                                )
                            }
                        }
                    }

                    // 5. Неоновая волна наружу при вспышке
                    if (flashing) {
                        val e = easeOutCubic(flashK)
                        val waveR = r0 + (outer - r0 - 2f * u) * e
                        val baseW = (2.6f * (1f - e) + 0.6f) * u
                        drawCircle(color = bCol.copy(alpha = 0.22f * (1f - e)), radius = waveR, center = Offset(cx, cy), style = Stroke(width = baseW + 6f * u))
                        drawCircle(color = bCol.copy(alpha = 0.80f * (1f - e)), radius = waveR, center = Offset(cx, cy), style = Stroke(width = baseW))
                    }
                }

                DesignStyle.CLASSIC -> {
                    // 1-в-1 с классическим PowerOrbView.kt
                    val r0 = outer * 0.78f
                    val r1 = outer * 0.71f
                    val main = when {
                        isOn -> warp.ok
                        isError -> warp.error
                        scanning || connecting -> warp.accentOrange
                        else -> warp.ringOff
                    }
                    val arcTopLeft = Offset(cx - r0, cy - r0)
                    val arcSize = Size(r0 * 2f, r0 * 2f)

                    if (phase != TunnelPhase.OFF) {
                        val haloAlpha = if (flashing) 0.42f * (1f - easeOutCubic(flashK)) + 0.16f else 0.18f
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(main.copy(alpha = haloAlpha), Color.Transparent),
                                center = Offset(cx, cy),
                                radius = outer
                            ),
                            center = Offset(cx, cy), radius = outer
                        )
                    }
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(warp.discA, warp.discB),
                            center = Offset(cx, cy - r1 * 0.25f),
                            radius = r1 * 1.15f
                        ),
                        radius = r1, center = Offset(cx, cy)
                    )
                    drawCircle(color = warp.ringOff.copy(alpha = 0.75f), radius = r0, center = Offset(cx, cy), style = Stroke(width = 5f * u))
                    when {
                        scanning -> {
                            val sweep = 360f * smoothProgress.coerceIn(0f, 1f)
                            drawArc(color = main, startAngle = -90f, sweepAngle = sweep, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 6f * u, cap = StrokeCap.Round))
                        }
                        connecting -> {
                            val start = (-90f + tSec * 360f / 1.35f) % 360f
                            drawArc(color = main, startAngle = start, sweepAngle = 95f, useCenter = false, topLeft = arcTopLeft, size = arcSize, style = Stroke(width = 6f * u, cap = StrokeCap.Round))
                        }
                        isOn || isError -> {
                            drawCircle(color = main, radius = r0, center = Offset(cx, cy), style = Stroke(width = 6f * u))
                        }
                    }
                    if (flashing) {
                        val e = easeOutCubic(flashK)
                        drawCircle(
                            color = main.copy(alpha = 0.65f * (1f - e)),
                            radius = r0 + (outer - r0 - 3f * u) * e,
                            center = Offset(cx, cy),
                            style = Stroke(width = (3f * (1f - e) + 0.8f) * u)
                        )
                    }
                }
            }
        }

        // Центральный логотип-щит + статус
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            if (shieldBitmap != null) {
                Image(
                    bitmap = shieldBitmap,
                    contentDescription = "WilyScout",
                    modifier = Modifier.size(if (ringSize >= 184.dp) 62.dp else 54.dp)
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = null,
                    modifier = Modifier.size(46.dp),
                    tint = if (isOn) warp.ok else warp.neonA
                )
            }
            Text(
                text = when (phase) {
                    TunnelPhase.CONNECTED -> "ЗАЩИЩЕНО"
                    TunnelPhase.SCANNING -> if (scanProgress >= 0f) "ПОДБОР ${(smoothProgress * 100).toInt()}%" else "ПОДБОР…"
                    TunnelPhase.CONNECTING -> "ПОДКЛЮЧЕНИЕ"
                    TunnelPhase.RECONNECTING -> "ПЕРЕКЛЮЧЕНИЕ"
                    TunnelPhase.ERROR -> "ОШИБКА"
                    TunnelPhase.OFF -> if (hasConfig) "ВКЛЮЧИТЬ" else "ПОДОБРАТЬ"
                },
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = when (phase) {
                    TunnelPhase.CONNECTED -> if (warp.designStyle == DesignStyle.PREMIUM) warp.neonB else warp.ok
                    TunnelPhase.ERROR -> warp.error
                    TunnelPhase.OFF -> MaterialTheme.colorScheme.onSurface
                    else -> warp.neonA
                }
            )
            if (phase == TunnelPhase.OFF) {
                Text(
                    text = "нажмите на щит",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/**
 * Живая схема маршрута на стилизованной карте — 1-в-1 с Android `RouteMapView.kt` (v1.10.51-beta3):
 *  • повёрнутая (-8°) сетка улиц и кварталов-домов (зерно 1126L) + диагональный проспект;
 *  • OFF: тусклый пунктир;
 *  • CONNECTING/RECONNECTING: 4-слойная светящаяся линия бежит от «Вы» к «Входу» каждые 1,5 с;
 *  • CONNECTED: плавная прорисовка всей линии маршрута (1100 мс) + ответвления (450 мс), затем замирает.
 */
@Composable
fun RouteMiniMapCard(
    state: DesktopUiState,
    onOpenRoutes: () -> Unit,
    modifier: Modifier = Modifier
) {
    val warp = LocalWarpColors.current
    val motion = LocalVisualMotion.current
    val phase = state.effectivePhase
    val isUp = state.tunnel.isUp
    val isConnecting = phase == TunnelPhase.CONNECTING || phase == TunnelPhase.RECONNECTING
    val hasSecond = state.settings.secondExitEnabled && state.settings.secondExitConf.isNotBlank()

    val entryLabel = state.tunnel.activeEndpoint.ifBlank {
        state.settings.lastTuneEndpoint.ifBlank { "Cloudflare WARP" }
    }
    val exitRegion = state.tunnel.exitInfo.regionLabel().takeIf { it != "не определён" } ?: "WARP"
    val secondLabel = when {
        hasSecond && state.tunnel.secondExitServer.isNotBlank() -> state.tunnel.secondExitServer
        hasSecond && state.tunnel.secondExitViaWarp -> "Double-Hop"
        hasSecond -> "Второй выход"
        else -> null
    }

    // Анимация карты 1-в-1 с RouteMapView.kt
    var prevPhase by remember { mutableStateOf(phase) }
    var animStartMs by remember { mutableStateOf(if (isUp) System.nanoTime() / 1_000_000L else 0L) }
    LaunchedEffect(phase) {
        if (isConnecting || (phase == TunnelPhase.CONNECTED && prevPhase != TunnelPhase.CONNECTED)) {
            animStartMs = System.nanoTime() / 1_000_000L
        } else if (phase == TunnelPhase.OFF || phase == TunnelPhase.ERROR) {
            animStartMs = 0L
        }
        prevPhase = phase
    }

    // «Лёгкий режим»: линия маршрута статична (полностью прорисована), кадров нет вообще.
    val animateRoute = !motion.reduceAnimations && LocalWindowFocused.current
    var nowMs by remember { mutableStateOf(System.nanoTime() / 1_000_000L) }
    LaunchedEffect(phase, animStartMs, animateRoute) {
        if (!animateRoute) return@LaunchedEffect
        while (true) {
            withFrameMillis {
                nowMs = System.nanoTime() / 1_000_000L
            }
            if (phase == TunnelPhase.CONNECTED && animStartMs > 0L && (nowMs - animStartMs) >= ROUTE_DRAW_MS + ROUTE_BRANCH_MS + 60L) {
                animStartMs = 0L
                break
            }
        }
    }

    val dark = warp.isDark
    val custom = warp.designStyle == DesignStyle.SOFT || warp.designStyle == DesignStyle.GLASS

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
            // Карта кварталов, улиц и анимированной линии маршрута
            Canvas(modifier = Modifier.matchParentSize()) {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@Canvas
                val d = density
                // 1.10.77: кварталы, улицы и проспект статичны — рисуем их один раз в растр и только
                // линию маршрута анимируем поверх. Раньше сетку домов пересчитывали каждый кадр
                // (сотни drawRect + Random(1126L)), из-за чего карта и «дёргала» интерфейс.
                drawCachedBitmap(
                    holder = motion.mapCache,
                    key = mapCacheKey(warp),
                    scale = 1f
                ) {
                    drawMapBase(warp)
                }
                // 2. Анимированная линия маршрута (Вы → Вход → Выход WARP [→ Второй выход])
                val pts = buildList {
                    add(Offset(w * 0.10f, h * 0.78f))
                    add(Offset(w * 0.28f, h * 0.78f))
                    add(Offset(w * 0.36f, h * 0.56f)) // Вход
                    add(Offset(w * 0.64f, h * 0.56f)) // Выход WARP
                    if (hasSecond) {
                        add(Offset(w * 0.78f, h * 0.72f))
                        add(Offset(w * 0.90f, h * 0.72f)) // Второй выход
                    } else {
                        add(Offset(w * 0.90f, h * 0.56f))
                    }
                }
                val cum = FloatArray(pts.size)
                for (i in 1 until pts.size) {
                    cum[i] = cum[i - 1] + hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y)
                }
                val totalLen = cum.last().coerceAtLeast(1f)
                val entryLen = cum[2]
                val reach = when {
                    !animateRoute -> if (isUp || isConnecting) totalLen else 0f
                    isConnecting -> {
                        val q = ((nowMs - animStartMs).coerceAtLeast(0L) % 1500L) / 1500f
                        entryLen * easeOutCubic(q)
                    }
                    isUp -> {
                        if (animStartMs > 0L) {
                            val e = ((nowMs - animStartMs) / ROUTE_DRAW_MS.toFloat()).coerceIn(0f, 1f)
                            totalLen * easeInOutQuad(e)
                        } else totalLen
                    }
                    else -> 0f
                }

                fun buildPartialPath(upTo: Float): Path = Path().apply {
                    moveTo(pts[0].x, pts[0].y)
                    var done = 0f
                    for (i in 1 until pts.size) {
                        val a = pts[i - 1]
                        val b = pts[i]
                        val seg = hypot(b.x - a.x, b.y - a.y).coerceAtLeast(0.01f)
                        if (done + seg <= upTo) {
                            lineTo(b.x, b.y)
                            done += seg
                        } else {
                            val f = ((upTo - done) / seg).coerceIn(0f, 1f)
                            lineTo(a.x + (b.x - a.x) * f, a.y + (b.y - a.y) * f)
                            break
                        }
                    }
                }

                val routeAcc = warp.neonA
                val routeCore = if (dark) Color(0xFFFFD6A0) else routeAcc
                // Будущий путь пунктиром
                drawPath(
                    path = buildPartialPath(totalLen),
                    color = routeAcc.copy(alpha = if (phase == TunnelPhase.OFF) 0.36f else 0.24f),
                    style = Stroke(
                        width = 1.6f * d,
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(4f * d, 6f * d))
                    )
                )
                // Светящаяся активная линия (4 слоя свечения + сердцевина, 1-в-1 с RouteMapView)
                if (reach > 0.5f) {
                    val activePath = buildPartialPath(reach)
                    val s = Stroke(width = 24f * d, cap = StrokeCap.Round, join = StrokeJoin.Round)
                    drawPath(path = activePath, color = routeAcc.copy(alpha = 0.10f), style = s)
                    drawPath(path = activePath, color = routeAcc.copy(alpha = if (dark) 0.22f else 0.18f), style = Stroke(width = 11f * d, cap = StrokeCap.Round, join = StrokeJoin.Round))
                    drawPath(path = activePath, color = routeAcc.copy(alpha = if (dark) 0.45f else 0.35f), style = Stroke(width = 5.5f * d, cap = StrokeCap.Round, join = StrokeJoin.Round))
                    drawPath(path = activePath, color = routeCore, style = Stroke(width = 2.2f * d, cap = StrokeCap.Round, join = StrokeJoin.Round))
                }

                // Узлы на линии
                val keyNodes = if (hasSecond) listOf(0, 2, 3, 5) else listOf(0, 2, 3)
                for (idx in keyNodes) {
                    val lit = idx == 0 || (isConnecting && idx == 2 && reach >= cum[idx] - 1f) || (isUp && reach >= cum[idx] - 1f)
                    val p = pts[idx]
                    val col = if (lit) (if (idx == 5) warp.blue else routeAcc) else warp.ringOff
                    if (lit) {
                        drawCircle(color = col.copy(alpha = 0.32f), radius = 9f * d, center = p)
                    }
                    drawCircle(color = col, radius = 4.2f * d, center = p)
                    drawCircle(color = if (lit) Color.White else warp.mapBg, radius = 1.8f * d, center = p)
                }

                // Мягкая виньетка
                val far = max(w, h) * 0.78f
                drawRect(
                    brush = Brush.radialGradient(
                        0f to Color.Transparent,
                        0.45f to Color.Transparent,
                        1f to if (dark) Color.Black.copy(alpha = 0.42f) else Color(0x163C325A),
                        center = Offset(w / 2f, h / 2f),
                        radius = far
                    )
                )
            }

            // Поверх карты — читаемая шапка маршрута и чипы узлов
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AltRoute,
                            contentDescription = null,
                            tint = warp.neonA,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = "Схема маршрута",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    Text(
                        text = if (hasSecond) "Двойной туннель →" else "Настроить →",
                        style = MaterialTheme.typography.labelSmall,
                        color = warp.neonA
                    )
                }

                // Зазор, чтобы подписи не закрывали светящуюся линию карты
                Spacer(Modifier.height(32.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    RouteNodeBadge("Вы", Icons.Rounded.Computer, warp.neonA, isActive = true)
                    RouteDashConnector(active = isUp || isConnecting, color = warp.neonA, modifier = Modifier.weight(1f))
                    RouteNodeBadge(
                        label = entryLabel.substringBefore(':').take(15),
                        icon = Icons.Rounded.Router,
                        color = if (isUp) warp.ok else warp.neonA,
                        isActive = isUp
                    )
                    RouteDashConnector(active = isUp, color = warp.ok, modifier = Modifier.weight(1f))
                    RouteNodeBadge(
                        label = exitRegion.take(12),
                        icon = Icons.Rounded.Public,
                        color = if (isUp) warp.ok else warp.off,
                        isActive = isUp
                    )
                    if (secondLabel != null) {
                        RouteDashConnector(active = isUp, color = warp.blue, modifier = Modifier.weight(1f))
                        RouteNodeBadge(
                            label = secondLabel.take(12),
                            icon = Icons.Rounded.VpnLock,
                            color = warp.blue,
                            isActive = isUp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RouteNodeBadge(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    color: Color,
    isActive: Boolean
) {
    val warp = LocalWarpColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = warp.bg0.copy(alpha = if (warp.isDark) 0.84f else 0.92f),
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, if (isActive) color.copy(alpha = 0.55f) else warp.cardStroke)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(13.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@Composable
private fun RouteDashConnector(active: Boolean, color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.height(2.dp)) {
        drawLine(
            color = if (active) color.copy(alpha = 0.85f) else color.copy(alpha = 0.30f),
            start = Offset(0f, size.height / 2f),
            end = Offset(size.width, size.height / 2f),
            strokeWidth = 2.dp.toPx(),
            pathEffect = if (active) null else PathEffect.dashPathEffect(floatArrayOf(5f, 5f))
        )
    }
}

/** Компактная карточка-метрика для панели быстрого состояния на Главной. */
@Composable
fun MiniStatTile(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    value: String,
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
                text = value,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/**
 * Интерактивный редактор процента масштаба/шрифта (70%–200%) в реальном времени:
 * нажимаешь прямо на число процентов, вводишь любое значение от 70 до 200 — и весь интерфейс
 * масштабируется мгновенно по мере ввода!
 */
@Composable
fun InlinePercentScaleControl(
    scale: Float,
    onScaleChange: (Float) -> Unit,
    compact: Boolean = false,
    modifier: Modifier = Modifier
) {
    val warp = LocalWarpColors.current
    val currentPct = (scale * 100f).roundToInt().coerceIn(70, 200)
    var textValue by remember {
        mutableStateOf(TextFieldValue(currentPct.toString(), selection = TextRange(currentPct.toString().length)))
    }
    var focused by remember { mutableStateOf(false) }
    // 1.10.77: масштаб применяется не на каждую цифру, а когда ввод остановился (350 мс) —
    // иначе каждая клавиша перестраивала всё дерево интерфейса и курсор «плыл».
    val scope = rememberCoroutineScope()
    var pendingScale by remember { mutableStateOf<Float?>(null) }

    // Синхронизируем текст при внешнем изменении масштаба (кнопки +/-, Ctrl +/-, пресеты), когда поле не редактируется
    LaunchedEffect(currentPct, focused) {
        if (!focused) {
            val s = currentPct.toString()
            if (textValue.text != s) {
                textValue = TextFieldValue(s, selection = TextRange(s.length))
            }
        }
    }

    fun commitOnFinish() {
        val parsed = textValue.text.toIntOrNull()
        val clamped = (parsed ?: currentPct).coerceIn(70, 200)
        val s = clamped.toString()
        textValue = TextFieldValue(s, selection = TextRange(s.length))
        if (clamped != currentPct) onScaleChange(clamped / 100f)
    }

    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(if (compact) 4.dp else 6.dp)
    ) {
        // Кнопка «−» (-5%)
        Surface(
            modifier = Modifier
                .size(if (compact) 24.dp else 30.dp)
                .clip(RoundedCornerShape(8.dp))
                .clickable { onScaleChange(((currentPct - 5).coerceIn(70, 200)) / 100f) },
            shape = RoundedCornerShape(8.dp),
            color = warp.surfaceHigh.copy(alpha = 0.65f),
            contentColor = MaterialTheme.colorScheme.onSurface,
            border = BorderStroke(1.dp, warp.cardStroke)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text("−", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
            }
        }

        // Кликабельный ввод процентов в реальном времени
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(8.dp))
                .background(
                    if (focused) warp.accentOrange.copy(alpha = 0.14f)
                    else warp.surfaceHigh.copy(alpha = 0.55f)
                )
                .border(
                    width = if (focused) 1.5.dp else 1.dp,
                    color = if (focused) warp.accentOrange else warp.cardStroke,
                    shape = RoundedCornerShape(8.dp)
                )
                .padding(horizontal = if (compact) 6.dp else 9.dp, vertical = if (compact) 3.dp else 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            BasicTextField(
                value = textValue,
                onValueChange = { incoming ->
                    val digits = incoming.text.filter { it.isDigit() }.take(3)
                    textValue = incoming.copy(text = digits)
                    // Меняем масштаб мгновенно в реальном времени, как только введено число 70..200!
                    val num = digits.toIntOrNull()
                    pendingScale = if (num != null && num in 70..200) num / 100f else null
                    scope.launch {
                        delay(350L)
                        val target = pendingScale ?: return@launch
                        pendingScale = null
                        onScaleChange(target)
                    }
                },
                singleLine = true,
                textStyle = MaterialTheme.typography.labelMedium.copy(
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center
                ),
                cursorBrush = SolidColor(warp.accentOrange),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Number,
                    imeAction = ImeAction.Done
                ),
                keyboardActions = KeyboardActions(onDone = { commitOnFinish() }),
                modifier = Modifier
                    .width(if (compact) 32.dp else 38.dp)
                    .onFocusChanged { st ->
                        val wasFocused = focused
                        focused = st.isFocused
                        if (st.isFocused && !wasFocused) {
                            // При клике сразу выделяем число — можно сразу печатать новый процент!
                            textValue = textValue.copy(selection = TextRange(0, textValue.text.length))
                        } else if (!st.isFocused && wasFocused) {
                            commitOnFinish()
                        }
                    }
            )
            Text(
                text = "%",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = if (focused) warp.accentOrange else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        // Кнопка «+» (+5%)
        Surface(
            modifier = Modifier
                .size(if (compact) 24.dp else 30.dp)
                .clip(RoundedCornerShape(8.dp))
                .clickable { onScaleChange(((currentPct + 5).coerceIn(70, 200)) / 100f) },
            shape = RoundedCornerShape(8.dp),
            color = warp.surfaceHigh.copy(alpha = 0.65f),
            contentColor = MaterialTheme.colorScheme.onSurface,
            border = BorderStroke(1.dp, warp.cardStroke)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text("+", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
            }
        }
    }
}
