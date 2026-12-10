package dev.warpscout.app

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import androidx.core.content.ContextCompat
import kotlin.math.cos
import kotlin.math.sin

/**
 * Круг главной кнопки упрощённого экрана: диск, кольцо и мягкое свечение вокруг.
 *
 * Своя View, а не картинка: цвета кольца и свечения зависят от состояния (выключен, подключаюсь,
 * работает, связи нет) и от темы, а рисовать их надо без единого пикселя растрового «стекла».
 * Анимации фона нет (так договорились: экран не должен тратить батарею, пока открыт). Движется
 * только дуга во время подключения — это индикатор работы, и он останавливается вместе с ним,
 * а также когда View не на экране.
 *
 * С 1.10.30 — кольцо-прогресс (так выбрал человек): пока идёт подбор, кольцо заполняется по ходу
 * поиска ([setProgress]), а при подключении по кольцу бежит светлая дуга. Заполнение плавное, но
 * анимируется только переход к новому значению (300 мс), без бесконечных циклов.
 *
 * Значок питания, надпись и таймер лежат поверх — обычными View в разметке: так их проще
 * озвучивать TalkBack и менять текстом, не перерисовывая круг.
 *
 * С 1.10.49-beta7 у кнопки два облика: классический (всё сказанное выше) и «Премиум» ([design],
 * рисует [PremiumOrbPainter]): неоновое кольцо со щитом, «микросхема» при подборе, бегущий свет при
 * подключении, вспышка щита при успехе. В «Премиуме» кадры идут, пока идёт подбор, подключение или
 * вспышка, и только пока кнопка на экране; в покое кадр рисуется один раз. Если в настройках телефона
 * анимации выключены — кадры неподвижные. С 1.10.49-beta8 так же устроены «Нежный» ([SoftOrbPainter]) и
 * «Стекло» ([GlassOrbPainter]) — у них свои картинки подбора, подключения и «подключено».
 */
class PowerOrbView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val discPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val innerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val progressPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val headPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val arcBox = RectF()

    private var state = STATE_OFF
    private var sweepStart = -90f
    private var spinner: ValueAnimator? = null

    /** Доля заполнения кольца, которая сейчас нарисована; меньше нуля — прогресса нет. */
    private var shownProgress = -1f

    /** Куда кольцо идёт. */
    private var targetProgress = -1f
    private var progressAnim: ValueAnimator? = null

    /** Шейдеры зависят от размера и цвета: пересобираем только когда меняется одно из двух. */
    private var shadersFor = ""

    /**
     * Облик кнопки по дизайну (с 1.10.49-beta7 «Премиум», с 1.10.49-beta8 ещё «Нежный» и «Стекло»; выбор —
     * «Оформление»): [Prefs.DESIGN_CLASSIC] — прежний вид, остальные рисует свой [OrbPainter] цветами
     * темы экрана.
     */
    var design: Int = Prefs.DESIGN_CLASSIC
        set(value) {
            if (field == value) return
            field = value
            painter = when (value) {
                Prefs.DESIGN_PREMIUM -> PremiumOrbPainter(context)
                Prefs.DESIGN_SOFT -> SoftOrbPainter(Design.look(context))
                Prefs.DESIGN_GLASS -> GlassOrbPainter(Design.look(context))
                else -> null
            }
            shadersFor = ""
            // У обликов разные аниматоры: старый останавливаем, нужный запустится заново.
            spinner?.cancel()
            spinner = null
            updateSpinner()
            invalidate()
        }

    /** Новый облик (не классический): кадры во время подбора, подключения и вспышки. */
    private val premium: Boolean get() = painter != null
    private var painter: OrbPainter? = null

    /** Когда началась вспышка «подключено» (uptime, мс); 0 — не было. Только «Премиум». */
    private var flashStart = 0L

    /**
     * «Волновая сетка» вокруг кнопки на время подключения второго выхода (beta4-10.36, просьба 07.12):
     * вид сверху на круговую волновую сетку из оранжевых и медных микроточек. Волны расходятся от
     * кнопки, как звук; высота волны задаёт яркость точки, поэтому видно рельеф. Цикл бесшовный (12 с).
     * Показывается только пока идёт настройка Proton — при обычном подключении и в покое её нет.
     */
    var waveConnect: Boolean = false
        set(value) {
            if (field == value) return
            field = value
            if (value) {
                // Новый показ — снова полная плотность; адаптация сама проредит, если не успеваем.
                waveStepFactor = 1f
                waveLastFrameNs = 0L
                waveSlowFrames = 0
            } else {
                waveDots = FloatArray(0)
                waveDotsFor = -1
            }
            updateSpinner()
            invalidate()
        }

    /**
     * Во сколько раз уменьшать саму кнопку, пока рисуется сетка (beta4-10.41): вид на время настройки
     * второго выхода растягивается, чтобы волнам было места, а кнопка остаётся прежнего размера.
     */
    var orbScale: Float = 1f
        set(value) {
            val v = if (value > 0.05f) value else 1f
            if (field == v) return
            field = v
            waveDotsFor = -1
            invalidate()
        }

    /**
     * Кадры сетки — по Choreographer (с 1.10.52.9), то есть ровно в такт vsync дисплея. Раньше был
     * свой таймер на 33 мс: кадры не совпадали с кадрами системы и рвались, когда главный поток был
     * занят. Если анимации в системе выключены, сетка рисует один неподвижный кадр — как и остальные
     * облики кнопки (см. [OrbPainter.draw], параметр animate).
     */
    private var waveTicking = false

    /** Время прошлого кадра сетки (наносекунды vsync); 0 — кадров ещё не было. */
    private var waveLastFrameNs = 0L

    /** Сколько кадров подряд пришли позже нормы — по ним решаем, что сетку пора проредить. */
    private var waveSlowFrames = 0

    /** Когда сетку прореживали в последний раз (uptime, мс): не чаще раза в секунду. */
    private var waveLastThinAt = 0L

    /**
     * Множитель шага между точками сетки. Растёт (сетка редеет, кадр дешевле), если кадры не
     * успевают за vsync; на новом показе сетки снова 1. Так анимация остаётся плавной на слабом
     * железе ценой плотности точек, а не ценой рывков.
     */
    private var waveStepFactor = 1f

    private val waveFrame = object : android.view.Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!waveConnect || !isAttachedToWindow || !isShown || !ValueAnimator.areAnimatorsEnabled()) {
                waveTicking = false
                return
            }
            // Адаптация плотности: 8 кадров подряд позже ~26 мс (пропуск vsync) — прореживаем сетку,
            // не чаще раза в секунду и не сильнее, чем в 2,2 раза.
            if (waveLastFrameNs != 0L) {
                val gapMs = (frameTimeNanos - waveLastFrameNs) / 1_000_000L
                if (gapMs > 26L) waveSlowFrames++ else waveSlowFrames = 0
                val nowUp = android.os.SystemClock.uptimeMillis()
                if (waveSlowFrames >= 8 && nowUp - waveLastThinAt > 1_000L && waveStepFactor < 2.2f) {
                    waveSlowFrames = 0
                    waveLastThinAt = nowUp
                    waveStepFactor = (waveStepFactor * 1.3f).coerceAtMost(2.2f)
                    waveDotsFor = -1
                }
            }
            waveLastFrameNs = frameTimeNanos
            invalidate()
            android.view.Choreographer.getInstance().postFrameCallback(this)
        }
    }

    /** Точки сетки: (радиус в долях половины кнопки, cos, sin, медь?) на точку. */
    private var waveDots = FloatArray(0)
    private var waveDotsFor = -1
    private val wavePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeCap = Paint.Cap.ROUND }
    private var waveBuf = FloatArray(0)
    private var waveZ = FloatArray(0)

    /** Радиус, внутри которого помещаются надписи кнопки, — для подгонки строки скорости. */
    fun innerRadius(): Float {
        val size = minOf(width, height).toFloat()
        val density = resources.displayMetrics.density
        return painter?.innerRadius(size, density) ?: (size / 2f * 0.76f - 7f * density)
    }

    /** Сменить состояние; одинаковое повторно не перерисовывает. */
    fun setState(newState: Int) {
        if (newState == state) return
        val old = state
        state = newState
        shadersFor = ""
        // «Премиум»: подключились — вспышка щита (подбор и подключение у кнопки — одно состояние).
        if (premium && newState == STATE_ON && old == STATE_CONNECTING && isShown) {
            flashStart = android.os.SystemClock.uptimeMillis()
        } else if (newState != STATE_ON) {
            flashStart = 0L
        }
        updateSpinner()
        invalidate()
    }

    /**
     * Прогресс подбора: 0..1 — кольцо заполнено на эту долю, null или меньше нуля — кольца-прогресса
     * нет (обычное кольцо состояния). Повтор того же значения ничего не делает. Заметный откат
     * назад (подбор начался заново: быстрый старт не подтвердился) — без анимации.
     */
    fun setProgress(fraction: Float?) {
        val target = fraction?.takeIf { it >= 0f }?.coerceIn(0f, 1f) ?: -1f
        if (kotlin.math.abs(target - targetProgress) < 0.002f) return
        targetProgress = target
        progressAnim?.cancel()
        progressAnim = null
        val from = shownProgress
        if (target < 0f || from < 0f || target < from - 0.25f || !isAttachedToWindow) {
            shownProgress = target
            updateSpinner()
            invalidate()
            return
        }
        progressAnim = ValueAnimator.ofFloat(from, target).apply {
            duration = 300L
            addUpdateListener { a ->
                shownProgress = a.animatedValue as Float
                invalidate()
            }
            start()
        }
        updateSpinner()
    }

    private fun color(res: Int): Int = ContextCompat.getColor(context, res)

    /** Светлый вариант цвета: дуга подключения «бежит светом» по кольцу. */
    private fun lighter(c: Int, k: Float): Int = Color.argb(
        Color.alpha(c),
        (Color.red(c) + (255 - Color.red(c)) * k).toInt().coerceIn(0, 255),
        (Color.green(c) + (255 - Color.green(c)) * k).toInt().coerceIn(0, 255),
        (Color.blue(c) + (255 - Color.blue(c)) * k).toInt().coerceIn(0, 255)
    )

    private fun accentFor(s: Int): Int = when (s) {
        STATE_ON -> color(R.color.orb_accent)
        STATE_CONNECTING -> color(R.color.orb_warn)
        STATE_ERROR -> color(R.color.orb_error)
        else -> color(R.color.orb_ring_off)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val size = minOf(width, height).toFloat()
        if (waveConnect && size > 0f) {
            // Кнопка того же размера, волны вокруг неё (просьбы 08.12–08.12): сетка занимает весь вид
            // (он на время настройки растянут), а сама кнопка рисуется уменьшенной на [orbScale] —
            // так её размер на экране не меняется, а облаку есть где разойтись.
            val cx = width / 2f
            val cy = height / 2f
            // Анимации выключены в системе — волна рисуется неподвижной (фаза 0), без бегущих кадров.
            val nowMs = if (ValueAnimator.areAnimatorsEnabled()) android.os.SystemClock.uptimeMillis() else 0L
            drawWaveGrid(canvas, cx, cy, size / 2f, nowMs)
            val k = orbScale.coerceIn(0.05f, 1f)
            canvas.save()
            canvas.translate(cx, cy)
            canvas.scale(k, k)
            canvas.translate(-cx, -cy)
            drawOrb(canvas)
            canvas.restore()
            return
        }
        drawOrb(canvas)
    }

    private fun drawOrb(canvas: Canvas) {
        painter?.let { p ->
            p.draw(
                canvas, width, height, state, shownProgress, android.os.SystemClock.uptimeMillis(), flashStart,
                ValueAnimator.areAnimatorsEnabled()
            )
            return
        }
        val size = minOf(width, height).toFloat()
        if (size <= 0f) return
        val cx = width / 2f
        val cy = height / 2f
        val outer = size / 2f
        val disc = outer * 0.76f
        val density = resources.displayMetrics.density
        val accent = accentFor(state)
        val key = "$width×$height:$state:$accent"
        if (key != shadersFor) {
            shadersFor = key
            // Свечение — только у «работает» и «связи нет»: выключенная кнопка не должна светиться.
            val glowAlpha = when (state) {
                STATE_ON -> 0.34f
                STATE_ERROR -> 0.28f
                STATE_CONNECTING -> 0.18f
                else -> 0f
            }
            glowPaint.shader = if (glowAlpha > 0f) {
                RadialGradient(
                    cx, cy, outer,
                    intArrayOf(withAlpha(accent, glowAlpha), withAlpha(accent, glowAlpha * 0.45f), Color.TRANSPARENT),
                    floatArrayOf(disc / outer, 0.86f, 1f),
                    Shader.TileMode.CLAMP
                )
            } else {
                null
            }
            discPaint.shader = LinearGradient(
                cx, cy - disc, cx, cy + disc,
                color(R.color.orb_disc_top), color(R.color.orb_disc_bottom),
                Shader.TileMode.CLAMP
            )
        }
        if (glowPaint.shader != null) canvas.drawCircle(cx, cy, outer, glowPaint)
        canvas.drawCircle(cx, cy, disc, discPaint)

        // Тонкое внутреннее кольцо даёт диску объём и в светлой, и в тёмной теме.
        innerPaint.strokeWidth = 1f * density
        innerPaint.color = withAlpha(color(R.color.orb_ring_off), 0.55f)
        canvas.drawCircle(cx, cy, disc - 7f * density, innerPaint)

        val showProgress = shownProgress >= 0f
        ringPaint.strokeWidth = 3f * density
        ringPaint.color = if (state == STATE_CONNECTING || showProgress) withAlpha(accent, 0.30f) else accent
        canvas.drawCircle(cx, cy, disc, ringPaint)
        arcBox.set(cx - disc, cy - disc, cx + disc, cy + disc)

        if (showProgress) {
            // Кольцо-прогресс подбора: заполненная часть — цветом состояния, конец — светлой точкой,
            // чтобы было видно, где поиск сейчас.
            val sweep = 360f * shownProgress
            progressPaint.strokeWidth = 4f * density
            progressPaint.color = accent
            if (sweep > 0.5f) canvas.drawArc(arcBox, -90f, sweep, false, progressPaint)
            val angle = Math.toRadians((-90f + sweep).toDouble())
            headPaint.color = lighter(accent, 0.55f)
            canvas.drawCircle(
                cx + disc * kotlin.math.cos(angle).toFloat(),
                cy + disc * kotlin.math.sin(angle).toFloat(),
                3.2f * density,
                headPaint
            )
        } else if (state == STATE_CONNECTING) {
            // Подключение: по кольцу бежит светлая дуга.
            arcPaint.strokeWidth = 3.5f * density
            arcPaint.color = lighter(accent, 0.45f)
            canvas.drawArc(arcBox, sweepStart, 80f, false, arcPaint)
        }
    }

    private fun withAlpha(c: Int, a: Float): Int =
        Color.argb((Color.alpha(c) * a).toInt().coerceIn(0, 255), Color.red(c), Color.green(c), Color.blue(c))

    /** «Премиум»: идёт вспышка «подключено». */
    private fun flashing(): Boolean =
        flashStart > 0L && android.os.SystemClock.uptimeMillis() - flashStart < PremiumOrbPainter.FLASH_MS

    /**
     * Дуга крутится только пока идёт подключение (не подбор с кольцом-прогрессом) и View видна. В
     * «Премиуме» кадры нужны и во время подбора («микросхема») и вспышки — тогда тот же аниматор
     * просто перерисовывает кнопку каждый кадр.
     */
    private fun updateSpinner() {
        val visible = isAttachedToWindow && isShown
        if (waveConnect) {
            // Волна живёт только на экране и только пока идёт настройка второго выхода. Кадры — по
            // Choreographer (с 1.10.52.9), в такт vsync: раньше был свой таймер на 33 мс, и на занятом
            // главном потоке кадры шли толчками. При выключенных в системе анимациях сетка рисуется
            // один раз неподвижной — уважение к настройке человека и экономия батареи.
            val animate = ValueAnimator.areAnimatorsEnabled()
            if (visible && animate && !waveTicking) {
                waveTicking = true
                waveLastFrameNs = 0L
                waveSlowFrames = 0
                android.view.Choreographer.getInstance().postFrameCallback(waveFrame)
            } else if ((!visible || !animate) && waveTicking) {
                waveTicking = false
                android.view.Choreographer.getInstance().removeFrameCallback(waveFrame)
            }
            // Без системных анимаций один кадр всё равно нужен: иначе сетка не появится вовсе.
            if (visible && !animate) invalidate()
            return
        }
        val need = if (premium) {
            visible && ValueAnimator.areAnimatorsEnabled() &&
                (state == STATE_CONNECTING || targetProgress >= 0f || flashing())
        } else {
            state == STATE_CONNECTING && targetProgress < 0f && visible
        }
        if (need && spinner == null && premium) {
            spinner = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 1_000L
                repeatCount = ValueAnimator.INFINITE
                interpolator = LinearInterpolator()
                addUpdateListener {
                    invalidate()
                    // Вспышка кончилась, а подключение уже не идёт — кадры больше не нужны.
                    if (state == STATE_ON && !flashing() && targetProgress < 0f) post { updateSpinner() }
                }
                start()
            }
        } else if (need && spinner == null) {
            spinner = ValueAnimator.ofFloat(0f, 360f).apply {
                duration = 1_400L
                repeatCount = ValueAnimator.INFINITE
                interpolator = LinearInterpolator()
                addUpdateListener { a ->
                    sweepStart = -90f + (a.animatedValue as Float)
                    invalidate()
                }
                start()
            }
        } else if (!need && spinner != null) {
            spinner?.cancel()
            spinner = null
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        updateSpinner()
    }

    override fun onDetachedFromWindow() {
        waveTicking = false
        android.view.Choreographer.getInstance().removeFrameCallback(waveFrame)
        spinner?.cancel()
        spinner = null
        progressAnim?.cancel()
        progressAnim = null
        if (targetProgress >= 0f) shownProgress = targetProgress
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        updateSpinner()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        updateSpinner()
    }

    // ---------------------------------------------------------------- волновая сетка

    private val t2 = (Math.PI * 2).toFloat()

    /** Шаг волн: всё кратно 2π/12, поэтому цикл замыкается без стыка. */
    private val waveW0 = t2 / 12f

    /** Высота поверхности: расходящиеся круги («звук»), мелкая рябь и общий пульс. */
    private fun waveHeight(rn: Float, th: Float, t: Float): Float {
        val env = ((rn - 0.3f) / 0.7f).coerceIn(0f, 1f)
        var w = 0.52f * sin(6f * t2 * rn - 2f * waveW0 * t)
        w += 0.34f * sin(2.6f * t2 * rn + 3f * waveW0 * t + 2f * th)
        w += 0.22f * sin(9f * t2 * rn - 5f * waveW0 * t + 3f * th)
        w += 0.26f * sin(4f * th + waveW0 * t)
        w += 0.16f * sin(7f * th - 2f * waveW0 * t + 1.3f)
        val pulse = 0.78f + 0.22f * sin(waveW0 * t)
        return w * env * pulse
    }

    /**
     * Сетка (кольца + лучи) рисуется одной пачкой точек на группу яркости: drawPoints с 5 000 точек —
     * один вызов на группу, а не 5 000 отдельных. Собирается заново только при смене размера.
     */
    private fun ensureWaveDots(outer: Float) {
        val key = (outer * 10f).toInt() + (waveStepFactor * 100f).toInt() * 100_000
        if (key == waveDotsFor && waveDots.isNotEmpty()) return
        waveDotsFor = key
        // [waveStepFactor] > 1 — сетка прорежена адаптацией: кадры не успевали за vsync (1.10.52.9).
        val step = 2.6f * resources.displayMetrics.density * waveStepFactor
        // Диск кнопки — 0.76 радиуса (см. drawOrb) и ещё [orbScale]. Сетка начинается ровно от внешнего
        // контура кнопки и никогда не заходит на неё: изгиб колец уводит точку внутрь до −9,1 %
        // (0,92 от изгиба и 0,988 от высоты волны), поэтому внутреннее кольцо сдвинуто на этот запас.
        // Не 0,99 снаружи: тот же изгиб доходит до +8 %, и крайние точки обрезались бы о край вида.
        val rOut = 0.91f
        val discRatio = 0.76f * orbScale.coerceIn(0.05f, 1f)
        val rIn = (discRatio / 0.9088f).coerceAtMost(rOut - 0.04f)
        var total = 0
        val rings = 16
        for (i in 0 until rings) {
            val rn = rIn + (rOut - rIn) * Math.pow((i / (rings - 1f)).toDouble(), 0.95).toFloat()
            total += maxOf(24, (t2 * rn * outer / step).toInt())
        }
        val spokes = 132
        val steps = maxOf(8, ((rOut - rIn) * outer / step).toInt())
        total += (spokes * (steps + 1))
        // На точку — два числа: радиус (в долях половины кнопки) и угол. Косинус и синус считаются
        // на кадр: так таблица вдвое короче, а лишние 5 000 cos/sin дешевле лишних 10 000 float.
        val arr = FloatArray(total * 2)
        var p = 0
        for (i in 0 until rings) {
            val rn = rIn + (rOut - rIn) * Math.pow((i / (rings - 1f)).toDouble(), 0.95).toFloat()
            val count = maxOf(24, (t2 * rn * outer / step).toInt())
            for (k in 0 until count) {
                arr[p++] = rn
                arr[p++] = (k / count.toFloat()) * t2
            }
        }
        for (j in 0 until spokes) {
            val th = (j / spokes.toFloat()) * t2
            for (k in 0..steps) {
                arr[p++] = rIn + ((rOut - rIn) * k) / steps
                arr[p++] = th
            }
        }
        waveDots = arr
        waveBuf = FloatArray(total * 2)
        waveZ = FloatArray(total)
    }

    private fun drawWaveGrid(canvas: Canvas, cx: Float, cy: Float, outer: Float, nowMs: Long) {
        ensureWaveDots(outer)
        val n = waveDots.size / 2
        if (n == 0) return
        val t = ((nowMs % 12_000L) / 1000f)
        // 4 группы яркости: в каждой свой цвет и ширина точки — этого хватает, чтобы читался рельеф.
        val counts = IntArray(BUCKETS)
        for (i in 0 until n) {
            val z = waveHeight(waveDots[i * 2], waveDots[i * 2 + 1], t)
            val zn = (z * 0.5f + 0.5f).coerceIn(0f, 1f)
            waveZ[i] = zn
            counts[(zn * BUCKETS).toInt().coerceIn(0, BUCKETS - 1)]++
        }
        val offsets = IntArray(BUCKETS + 1)
        for (b in 0 until BUCKETS) offsets[b + 1] = offsets[b] + counts[b]
        val cursor = offsets.copyOf()
        val tight = 0.05f
        for (i in 0 until n) {
            val rn = waveDots[i * 2]
            val zn = waveZ[i]
            val th = waveDots[i * 2 + 1]
            val cs = cos(th)
            val sn = sin(th)
            val bend = 1f + 0.05f * sin(3f * th + waveW0 * t + 1.1f) + 0.03f * sin(5f * th - 1.5f * waveW0 * t)
            val rr = outer * rn * bend * (1f + 0.012f * (zn * 2f - 1f))
            val idx = (cursor[(zn * BUCKETS).toInt().coerceIn(0, BUCKETS - 1)]++) * 2
            waveBuf[idx] = cx + cs * rr
            waveBuf[idx + 1] = cy + sn * rr
            if (zn < tight) waveBuf[idx] = -10_000f
        }
        val density = resources.displayMetrics.density
        for (b in 0 until BUCKETS) {
            val from = offsets[b] * 2
            val cnt = counts[b] * 2
            if (cnt <= 0) continue
            wavePaint.color = when (b) {
                0 -> Color.argb((255 * 0.22f).toInt(), 184, 115, 51)
                1 -> Color.argb((255 * 0.45f).toInt(), 255, 138, 31)
                2 -> Color.argb((255 * 0.75f).toInt(), 255, 138, 31)
                else -> Color.argb(255, 255, 201, 138)
            }
            wavePaint.strokeWidth = (0.9f + 0.35f * b) * density
            canvas.drawPoints(waveBuf, from, cnt, wavePaint)
        }
    }

    companion object {
        const val STATE_OFF = 0
        const val STATE_CONNECTING = 1
        const val STATE_ON = 2

        /** Туннель поднят, но проверка связи не получила ответа. */
        const val STATE_ERROR = 3

        /** Группы яркости точек волновой сетки: в каждой свой цвет и размер. */
        private const val BUCKETS = 4
    }
}
