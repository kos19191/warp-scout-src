package dev.warpscout.app

import android.content.Context
import android.os.Debug
import android.os.Handler
import android.os.Looper

/**
 * Пульс интерфейса (beta4-10.24).
 *
 * Зачем. Отчёт об аварии показал: приложение прожило 4 секунды и исчезло **без исключения** —
 * значит его закрыли снаружи. Снаружи бывает три причины: система решила, что приложение зависло
 * (не отвечает на нажатия несколько секунд), кончилась память, или его прибил «оптимизатор»
 * производителя. Все три выглядят одинаково: экран пропал, в журнале пусто.
 *
 * Различить их можно только по последним секундам жизни. Поэтому раз в две секунды отдельный поток
 * пишет в журнал: сколько памяти занято, сколько потоков, какой шаг экрана идёт и **насколько
 * отстаёт главный поток** (отметка ставится из главного потока каждую секунду; если она старая —
 * главный поток занят и приложение вот-вот сочтут зависшим). Тогда в следующем отчёте видно, что
 * именно происходило перед обрывом.
 *
 * Пульс живёт только пока экран на виду: в фоне он не нужен и журнал не засоряет.
 */
object LifeBeat {

    /** Что сейчас делает экран: пишется в пульс, чтобы обрыв был привязан к шагу. */
    @Volatile
    var step: String = ""

    /** Кто пишет пульс: «сервис» для процесса туннеля, пусто — для интерфейса (beta4-10.26). */
    @Volatile
    var tag: String = ""

    @Volatile
    private var running = false

    /**
     * Как часто отмечаться главному потоку. Для экрана — раз в секунду (там всё равно горит
     * подсветка и лишний вызов ничего не стоит), для сервиса — вчетверо реже пульса: сервис живёт
     * всю ночь, и будить процессор шестьдесят раз в минуту ради отметки «жив» незачем
     * (beta4-10.33). Порог «главный поток занят» считается от этого же шага.
     */
    @Volatile
    private var tickMs = 1_000L

    @Volatile
    private var beatMs = 2_000L

    @Volatile
    private var lastMainTick = 0L

    private val main = Handler(Looper.getMainLooper())

    private var tick: Runnable? = null
    private var worker: Thread? = null

    fun start(context: Context, intervalMs: Long = 2_000L) {
        if (running) return
        running = true
        beatMs = intervalMs
        tickMs = if (intervalMs >= 10_000L) intervalMs / 4 else 1_000L
        lastMainTick = System.currentTimeMillis()
        val beat = object : Runnable {
            override fun run() {
                if (!running) return
                lastMainTick = System.currentTimeMillis()
                main.postDelayed(this, tickMs)
            }
        }
        tick = beat
        main.post(beat)
        worker = Thread({
            while (running) {
                runCatching { Thread.sleep(intervalMs) }
                if (!running) break
                runCatching { write() }
            }
        }, "warpscout-lifebeat").apply { isDaemon = true; start() }
    }

    fun stop() {
        running = false
        tick?.let { runCatching { main.removeCallbacks(it) } }
        tick = null
        worker = null
    }

    @Volatile
    private var lastStackAt = 0L

    /** Верхние кадры главного потока: имя метода виновника, без адресов и внутренностей. */
    private fun mainStack(): String {
        val frames = runCatching { Looper.getMainLooper().thread.stackTrace }.getOrNull() ?: return "    ?"
        return frames.take(12).joinToString("\n") { "    at " + it.toString() }
    }

    private fun write() {
        val now = System.currentTimeMillis()
        val rt = Runtime.getRuntime()
        val used = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024)
        val max = rt.maxMemory() / (1024 * 1024)
        val native = runCatching { Debug.getNativeHeapAllocatedSize() / (1024 * 1024) }.getOrDefault(-1L)
        val lag = now - lastMainTick
        val line = StringBuilder()
            .append(if (tag.isBlank()) "" else tag + ": ")
            .append("жив: память ").append(used).append('/').append(max).append(" МБ")
            .append(", нативная ").append(native).append(" МБ")
            .append(", потоков ").append(Thread.activeCount())
            .append(", шаг «").append(step.ifBlank { "—" }).append('»')
        // Отметка старше шага отметок — главный поток занят: именно это система и называет ANR.
        val lagLimit = tickMs + 2_500L
        if (lag > lagLimit) line.append(", главный поток занят ").append(lag).append(" мс")
        TunnelDebug.stage(line.toString())
        // Зависший главный поток — это ANR, и система закрывает такое приложение. Чтобы не гадать,
        // какой именно код держит поток, печатаем его стек: по этим строкам видно виновника
        // (beta4-10.26). Стек другого потока безопасно читать нечасто: не чаще двух пульсов подряд.
        if (lag > lagLimit && now - lastStackAt > maxOf(4_000L, beatMs * 2)) {
            lastStackAt = now
            runCatching { TunnelDebug.stage("главный поток сейчас:\n" + mainStack()) }
        }
        // Отметка времени в настройках убрана (beta4-10.33): её никто не читал, а запись файла
        // каждые две секунды на экране и каждые пятнадцать в сервисе — чистая работа вхолостую.
    }
}
