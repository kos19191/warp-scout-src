import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.model.*
import dev.warpscout.core.tune.*

private var pass = 0
private var fail = 0
private fun check(name: String, ok: Boolean) { if (ok) { pass++; println("  ok   $name") } else { fail++; println("  FAIL $name") } }

fun main() {
    val none = JunkProfile("none", emptyList())
    val chrome = JunkLibrary.chrome()
    val tls = JunkLibrary.tlsFixed()

    // --- maskPriority ---
    check("chrome выше tls-fixed", maskPriority(chrome) < maskPriority(tls))
    check("none — самый низкий", maskPriority(none) > maskPriority(tls))
    check("неизвестная маска между quic и none", maskPriority(JunkProfile("x", listOf(JunkChunk.Literal(byteArrayOf(1))))) in 0..4)

    // --- preferredCoarseMask ---
    run {
        check("выбирает chrome среди всех", preferredCoarseMask(listOf(none, tls, chrome)).name == chrome.name)
        check("без масок — chrome по умолчанию", preferredCoarseMask(listOf(none)).name.startsWith("chrome:"))
        check("none не выбирается", preferredCoarseMask(listOf(none, tls)).name != "none")
    }

    // --- secondaryCoarseMask ---
    run {
        val second = secondaryCoarseMask(listOf(chrome, tls), chrome)
        check("запасная маска другого семейства", second != null && second.kind != chrome.kind && second.name != chrome.name)
        check("единственная маска — запасной нет", secondaryCoarseMask(listOf(chrome), chrome) == null)
    }

    // --- resolvePhase2Profiles ---
    run {
        val got = resolvePhase2Profiles(listOf(none, chrome), plainDeadInCoarse = false, null)
        check("WG живой — профили не трогаем", got.map { it.name } == listOf("none", "chrome:"+JunkLibrary.CHROME_SNI) || got.size == 2)
        check("WG живой — none остался", got.any { it.isEmpty })
    }
    run {
        val got = resolvePhase2Profiles(listOf(none, chrome), plainDeadInCoarse = true, chrome)
        check("WG мёртв — none выброшен", got.none { it.isEmpty })
        check("WG мёртв — маска осталась", got.any { !it.isEmpty })
    }
    run {
        // Главный баг: выбран только none, чистый WG мёртв, маска нашла точки.
        val got = resolvePhase2Profiles(listOf(none), plainDeadInCoarse = true, chrome)
        check("только none + мёртвый WG → подставлена рабочая маска", got.none { it.isEmpty } && got.isNotEmpty())
        check("подставлена именно сработавшая маска", got.first().name == chrome.name)
        check("добирается базовый набор, но не больше четырёх", got.size <= 4)
    }
    run {
        val got = resolvePhase2Profiles(listOf(none), plainDeadInCoarse = true, null)
        check("нет сработавшей маски — берём базовый набор", got.none { it.isEmpty } && got.isNotEmpty())
    }
    run {
        val all = JunkLibrary.serviceOrder().map { it.name }.toSet()
        val got = resolvePhase2Profiles(listOf(none), plainDeadInCoarse = true, chrome, all)
        check("всё исключено — не падаем, возвращаем что-то непустое", got.isNotEmpty())
    }

    // --- mergeCoarse ---
    run {
        val ep = Endpoint("162.159.192.1", 500)
        val a = EndpointStats(ep, listOf(ProbeSample(ep, Verdict.UDP_SILENT, 90.0)), Verdict.UDP_SILENT, replies = 0, attempts = 1)
        val b = EndpointStats(ep, listOf(ProbeSample(ep, Verdict.HANDSHAKE_OK, 200.0)), Verdict.HANDSHAKE_OK, replies = 1, attempts = 1)
        val merged = mergeCoarse(listOf(a), listOf(b))
        check("объединение берёт лучший вердикт", merged.size == 1 && merged[0].bestVerdict == Verdict.HANDSHAKE_OK)
    }
    run {
        val ep = Endpoint("162.159.192.1", 500)
        val fast = EndpointStats(ep, listOf(ProbeSample(ep, Verdict.HANDSHAKE_OK, 50.0)), Verdict.HANDSHAKE_OK, replies = 1, attempts = 1)
        val slow = EndpointStats(ep, listOf(ProbeSample(ep, Verdict.HANDSHAKE_OK, 120.0)), Verdict.HANDSHAKE_OK, replies = 1, attempts = 1)
        val merged = mergeCoarse(listOf(slow), listOf(fast))
        check("при равном вердикте — меньший RTT", merged.size == 1 && merged[0].minRtt == 50.0)
    }
    run {
        val e1 = Endpoint("162.159.192.1", 500)
        val e2 = Endpoint("188.114.97.1", 2408)
        val merged = mergeCoarse(
            listOf(EndpointStats(e1, listOf(ProbeSample(e1, Verdict.HANDSHAKE_OK, 40.0)), Verdict.HANDSHAKE_OK, 1, 1)),
            listOf(EndpointStats(e2, listOf(ProbeSample(e2, Verdict.HANDSHAKE_OK, 60.0)), Verdict.HANDSHAKE_OK, 1, 1))
        )
        check("разные точки не схлопываются", merged.size == 2)
        check("порядок первого прохода сохранён", merged[0].endpoint.port == 500)
    }
    run {
        val merged = mergeCoarse(emptyList(), emptyList())
        check("пустые списки — пусто", merged.isEmpty())
    }

    println("ИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("провалов: $fail")
}
