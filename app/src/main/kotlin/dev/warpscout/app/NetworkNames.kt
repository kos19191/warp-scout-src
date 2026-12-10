package dev.warpscout.app

import android.content.Context

/**
 * Имена сетей, которые задал человек (с 1.10.52).
 *
 * Зачем. Память точек и шума знает сеть по ключу [NetIdentity] — «Wi-Fi·192.168.1.1» или
 * «мобильная·25001»: без доступа к местоположению имени Wi-Fi (SSID) у приложения нет, а шлюз и
 * код оператора система отдаёт свободно. Но «192.168.1.1» ничего не говорит человеку, поэтому на
 * экране «Память сетей» каждой сети можно дать имя («Дом», «Работа»). Имя — только подпись:
 * ключом остаётся [NetIdentity], поэтому переименование не ломает память, а смена шлюза (другой
 * роутер) просто создаст новую сеть.
 *
 * Хранится в общих настройках («warpscout»): экран живёт в процессе интерфейса, туннель имена не
 * читает. Ключ настройки — «netName:<ключ сети>»; в резервную копию попадают вместе с остальными
 * настройками.
 */
object NetworkNames {

    private const val PREFS = "warpscout"
    private const val PREFIX = "netName:"

    /** Имя, которое человек дал сети [key]; пусто — имени нет. */
    fun nameFor(context: Context, key: String): String =
        runCatching {
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(PREFIX + key, "").orEmpty()
        }.getOrDefault("")

    /** Задать имя сети; пустое — вернуться к показу ключа. */
    fun setName(context: Context, key: String, name: String) {
        val trimmed = name.trim().take(MAX_NAME)
        runCatching {
            val edit = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
            if (trimmed.isEmpty()) edit.remove(PREFIX + key) else edit.putString(PREFIX + key, trimmed)
            edit.apply()
        }
    }

    /** Забыть имя вместе с сетью (удаление на экране «Память сетей»). */
    fun clear(context: Context, key: String) = setName(context, key, "")

    /** Как показать сеть человеку: имя, если оно есть, иначе сам ключ. */
    fun display(context: Context, key: String): String = nameFor(context, key).ifEmpty { key }

    /** Имена не длиннее строчки: они ещё и в узком диалоге. */
    private const val MAX_NAME = 40
}
