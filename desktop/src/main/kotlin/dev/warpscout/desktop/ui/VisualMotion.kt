package dev.warpscout.desktop.ui

import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Canvas
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.drawscope.CanvasDrawScope
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import kotlin.math.roundToInt

/**
 * Переиспользуемый растр под статичные части интерфейса (1.10.77).
 *
 * Зачем: фон окна и кварталы карты маршрута рисуются сотнями примитивов и градиентов. Раньше они
 * пересчитывались на каждую перерисовку кадра — именно это давало «рваные» анимации на слабых ПК.
 * Теперь статичная часть рисуется один раз в этот растр, а кадр — это один `drawImage`.
 *
 * Память под контролем: растр один на весь процесс, пересоздаётся только при смене размера
 * (и только по ключу — тема/дизайн), а на очень больших окнах вызывающий код вообще отказывается
 * от кэша.
 */
class BitmapCacheHolder {
    var image: ImageBitmap? = null
        private set
    var width: Int = 0
        private set
    var height: Int = 0
        private set
    private var key: Any? = null

    /** true, если растр перерисован в этом вызове и его надо отрисовать заново. */
    var fresh: Boolean = false
        private set

    fun get(pxWidth: Int, pxHeight: Int, cacheKey: Any): ImageBitmap {
        val current = image
        if (current == null || pxWidth != width || pxHeight != height) {
            width = pxWidth
            height = pxHeight
            key = cacheKey
            image = ImageBitmap(pxWidth, pxHeight)
            fresh = true
            return image!!
        }
        fresh = cacheKey != key
        if (fresh) key = cacheKey
        return current
    }

    fun release() {
        image = null
        width = 0
        height = 0
        key = null
        fresh = false
    }
}

/**
 * Рисует содержимое в растр из [holder] и выводит его одним `drawImage`.
 *
 * [scale] — сколько единиц компоуза приходится на пиксель растра (на экране с масштабом
 * Windows 150 % растр крупнее окна, иначе линии после масштабирования «плывут»).
 */
internal fun DrawScope.drawCachedBitmap(
    holder: BitmapCacheHolder,
    key: Any,
    scale: Float,
    content: DrawScope.() -> Unit
) {
    val pxW = (size.width * scale).toInt()
    val pxH = (size.height * scale).toInt()
    if (pxW <= 0 || pxH <= 0) return
    val bitmap = holder.get(pxW, pxH, key)
    if (holder.fresh) {
        val canvas = Canvas(bitmap)
        CanvasDrawScope().draw(
            density = Density(scale, scale * 0.75f),
            layoutDirection = LayoutDirection.Ltr,
            canvas = canvas,
            size = Size(pxW.toFloat(), pxH.toFloat())
        ) {
            content()
        }
    }
    drawImage(
        image = bitmap,
        srcSize = IntSize(pxW, pxH),
        dstSize = IntSize(size.width.roundToInt(), size.height.roundToInt()),
        filterQuality = FilterQuality.Low
    )
}

/**
 * Настройки «дорогих» визуальных эффектов — один объект на всё окно.
 *
 * [reduceAnimations] включается в Настройках («Меньше движения») или системной переменной
 * `WILYSCOUT_REDUCE_ANIMATIONS=1`: вращение кольца и бегущая линия маршрута заменяются статичными
 * кадрами. Такой режим возвращает 0 % CPU в покое и убирает рывки на встроенной графике.
 */
class VisualMotionSettings(val reduceAnimations: Boolean) {
    /** Один растр на всё приложение: фон окна. */
    val backdropCache = BitmapCacheHolder()

    /** Отдельный небольшой растр: кварталы и улицы карты маршрута. */
    val mapCache = BitmapCacheHolder()

    companion object {
        fun fromEnvironment(): VisualMotionSettings {
            val raw = System.getenv("WILYSCOUT_REDUCE_ANIMATIONS")?.lowercase()
            return VisualMotionSettings(reduceAnimations = raw == "1" || raw == "true" || raw == "yes")
        }
    }
}

val LocalVisualMotion = staticCompositionLocalOf { VisualMotionSettings(reduceAnimations = false) }

/**
 * Видно ли окно на экране (не свёрнуто в трей и не спрятано).
 *
 * Пока окно невидимо, кадровые циклы кольца и карты спят: раньше они продолжали тикать
 * каждые 16 мс даже в трее, впустую занимая ядро и мешая показывать ровные кадры после
 * возврата окна.
 */
val LocalWindowFocused = staticCompositionLocalOf { true }
