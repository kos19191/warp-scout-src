import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.tune.resolveActiveProfiles

private var pass = 0
private var fail = 0
private fun check(name: String, ok: Boolean) {
    if (ok) { pass++; println("  ok   $name") } else { fail++; println("  FAIL $name") }
}

fun main() {
    val none = JunkProfile("none", emptyList())
    val tls = JunkProfile("tls", listOf(dev.warpscout.core.model.JunkChunk.Literal("x".toByteArray())))
    val chrome = JunkLibrary.defaultPool().first { !it.isEmpty }

    // 1. Обычный случай: замерзший профиль выбрасывается, остальные остаются.
    run {
        val got = resolveActiveProfiles(listOf(none, tls), setOf("none"))
        check("замерзший выброшен", got.map { it.name } == listOf("tls"))
    }

    // 2. Ничего не замерзло — список не меняется.
    run {
        val got = resolveActiveProfiles(listOf(none, tls), emptySet())
        check("без исключений список тот же", got.map { it.name } == listOf("none", "tls"))
    }

    // 3. Главный баг: единственный выбранный профиль замерз — раньше возвращался он же.
    run {
        val got = resolveActiveProfiles(listOf(none), setOf("none"))
        check("не возвращает замерзший none", got.none { it.name == "none" })
        check("подставлены непустые маски", got.isNotEmpty() && got.all { !it.isEmpty })
        check("масок не больше четырёх", got.size <= 4)
    }

    // 4. Маски тоже замерзли — берём что осталось, но не пустоту наугад.
    run {
        val pool = JunkLibrary.defaultPool()
        val allNames = pool.map { it.name }.toSet()
        val got = resolveActiveProfiles(listOf(none), allNames)
        check("все маски исключены — исходный список как последний шанс", got.map { it.name } == listOf("none"))
    }

    // 5. Замена не берёт профиль из excluded, если есть альтернатива.
    run {
        val got = resolveActiveProfiles(listOf(none), setOf("none", chrome.name))
        check("исключённая маска не подставляется", got.none { it.name in setOf("none", chrome.name) })
    }

    println("ИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("провалов: $fail")
}
