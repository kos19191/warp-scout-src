package dev.warpscout.core.net

/** Чистая классификация результатов отдельных сетевых слоёв; DNS не подменяет вывод Cloudflare. */
object ConnectionLayerDiagnosis {
    data class Result(
        /** null — физический trace недоступен; иначе состояние именно пути до WilyScout. */
        val externalWarp: Boolean?,
        /** FakeIP замечен в DNS физической сети, но отсутствует в ответах независимого DoH. */
        val routerFakeIp: Boolean,
    )

    fun assess(
        physicalTrace: CfTrace?,
        routerDns: List<String>,
        dohDns: List<String>?,
    ): Result = Result(
        externalWarp = physicalTrace?.viaWarp,
        routerFakeIp = dohDns != null &&
            routerDns.any { TelegramMedia.isSingBoxFakeIp(it) } &&
            dohDns.none { TelegramMedia.isSingBoxFakeIp(it) },
    )
}
