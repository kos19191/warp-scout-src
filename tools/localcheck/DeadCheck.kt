import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.model.*
import dev.warpscout.core.tune.*

private var pass = 0; private var fail = 0
private fun check(n: String, ok: Boolean) { if (ok) { pass++; println("  ok   $n") } else { fail++; println("  FAIL $n") } }

private val ep1 = Endpoint("162.159.192.1", 500)
private val ep2 = Endpoint("162.159.194.1", 2408)

private fun cand(junk: JunkProfile, ep: Endpoint, replies: Int, data: Boolean, score: Int = 50): Candidate {
    val samples = buildList {
        repeat(replies) { add(ProbeSample(ep, Verdict.HANDSHAKE_OK, 50.0, profile = junk.name, dataMs = if (data) 30.0 else null)) }
    }
    val stats = EndpointStats(ep, samples, if (replies > 0) Verdict.HANDSHAKE_OK else Verdict.UDP_SILENT, replies, 1)
    return Candidate(
        config = WarpConfig(name = "t", account = WarpAccount("a", "b"), endpoint = ep, junk = junk),
        stats = stats,
        parts = ScoreParts(confirmed = score),
        resourcesOk = if (data) 2 else 0,
        resourcesTotal = 2,
        site = "HEL"
    )
}

private fun report(vararg c: Candidate) = TuningReport("", "", "p", c.toList(), emptyList(), 10)

fun main() {
    val none = JunkLibrary.none()
    val chrome = JunkLibrary.chrome()

    // 1. Главный сценарий: none не ответил ни разу, chrome дал данные.
    run {
        val r = report(
            cand(none, ep1, 0, false), cand(none, ep2, 0, false),
            cand(chrome, ep1, 1, true), cand(chrome, ep2, 1, true)
        )
        val dead = deadProfiles(r)
        check("none признан мёртвым", "none" in dead)
        check("chrome не признан мёртвым", "chrome:"+JunkLibrary.CHROME_SNI !in dead)
        check("рабочая маска найдена", workingMask(r)?.name == chrome.name)
    }

    // 2. Осторожность: один ответ был — профиль не трогаем.
    run {
        val r = report(
            cand(none, ep1, 1, false), cand(none, ep2, 0, false),
            cand(chrome, ep1, 1, true)
        )
        check("был ответ — не объявляем мёртвым", "none" !in deadProfiles(r))
    }

    // 3. Осторожность: проверена всего одна точка.
    run {
        val r = report(cand(none, ep1, 0, false), cand(chrome, ep1, 1, true))
        check("одной точки мало для приговора", "none" !in deadProfiles(r))
    }

    // 4. Данных нет ни с чем — ничего не помечаем.
    run {
        val r = report(cand(none, ep1, 0, false), cand(none, ep2, 0, false), cand(chrome, ep1, 0, false))
        check("нет данных ни с чем — не приговариваем", deadProfiles(r).isEmpty())
        check("рабочей маски нет", workingMask(r) == null)
    }

    // 5. Всё работает — мёртвых нет.
    run {
        val r = report(cand(none, ep1, 1, true), cand(chrome, ep2, 1, true))
        check("всё работает — мёртвых нет", deadProfiles(r).isEmpty())
    }

    // 6. workingMask предпочитает ту маску, где реально прошли данные.
    run {
        val tls = JunkLibrary.tlsFixed()
        val r = report(
            cand(tls, ep1, 1, false, score = 99),   // высокий балл, но данные не пошли
            cand(chrome, ep2, 1, true, score = 40)  // ниже балл, зато данные идут
        )
        check("рабочая маска — та, где пошли данные", workingMask(r)?.name == chrome.name)
    }

    // 7. none никогда не считается «маской, которой пробивает».
    run {
        val r = report(cand(none, ep1, 1, true))
        check("none не предлагается как маска", workingMask(r) == null)
    }

    println("ИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("провалов: $fail")
}
