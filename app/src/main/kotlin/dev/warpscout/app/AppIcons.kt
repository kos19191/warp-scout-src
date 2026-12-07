package dev.warpscout.app

import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Иконки приложений — в фоне и с памятью на весь процесс (beta4-10.44).
 *
 * Зачем. Журнал Samsung SM-N985F, 07.12, 17:50:32–17:50:40: «главный поток занят 4884 → 6904 →
 * 8905 → 10912 мс», а стек в этот момент — `ApplicationPackageManager.getApplicationIcon` →
 * `SemAppIconSolution.checkAppIconThemePackage` → `Settings$System.getString`. То есть каждая
 * иконка у Samsung — это ещё и запрос к настройкам через binder, и стоит она десятки миллисекунд.
 * Список приложений строился целиком за один проход (сотни строк), каждая строка читала иконку
 * на главном потоке — экран замирал до 11 с, а система за такое закрывает приложение (ANR).
 *
 * Теперь строка сразу показывает то, что уже в памяти (или ничего), а иконка приходит из
 * единственного фонового потока и подставляется, если строка всё ещё показывает то же приложение.
 * Кэш на процесс: повторный вход в список иконки уже не читает.
 */
object AppIcons {

    /** Сколько иконок держим в памяти. Одна иконка ~несколько КБ, 300 приложений — это мелочь. */
    private const val CACHE_SIZE = 300

    private val cache = LruCache<String, Drawable>(CACHE_SIZE)
    private val pending: MutableSet<String> = Collections.newSetFromMap(ConcurrentHashMap())
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "warpscout-icons").apply { isDaemon = true }
    }

    /** Иконка, если она уже прочитана. Не читает диск и не трогает binder. */
    fun cached(pkg: String): Drawable? = cache.get(pkg)

    /**
     * Иконка приложения: сразу из памяти или null (строка останется с заглушкой).
     *
     * [apply] вызовется на главном потоке, когда иконка готова; вызывающий обязан проверить, что
     * строка всё ещё про это приложение (список переиспользуется и перестраивается).
     */
    fun load(pm: PackageManager, pkg: String, apply: (Drawable) -> Unit): Drawable? {
        cache.get(pkg)?.let { return it }
        if (!pending.add(pkg)) return null
        worker.execute {
            val icon = runCatching { pm.getApplicationIcon(pkg) }.getOrNull()
            if (icon != null) {
                synchronized(cache) { cache.put(pkg, icon) }
                main.post { apply(icon) }
            }
            pending.remove(pkg)
        }
        return null
    }

    /** Забыть всё: после обновления приложения или смены темы иконки могли смениться. */
    fun forget() {
        synchronized(cache) { cache.evictAll() }
    }
}
