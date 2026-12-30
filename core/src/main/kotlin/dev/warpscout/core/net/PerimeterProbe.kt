package dev.warpscout.core.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Зонд периметра: классификация сети при изоляционных режимах оператора —
 * открыта ли заграница по TCP/UDP, режется ли TLS по SNI, достижимы ли
 * российские облака/сервисы и RU-DoH. Чистая разведка: туннель не трогает,
 * ключи не использует, маршруты не меняет.
 *
 * Зачем: при полной изоляции («белые списки») подбор WARP-точек вслепую
 * бесполезен — сначала нужно понять, какие каналы вообще выжили, и только
 * потом выбирать стратегию (штатный подбор / whitelist-мусор / QUIC / мост).
 * Сервер проекту для этого не нужен: цели — публичные RU-сервисы и заграничный
 * контрольный эндпоинт 162.159.198.2.
 */
object PerimeterProbe {

    /** RU-цели: крупные сервисы/облака за whitelist-SNI. */
    private val RU_HOSTS = listOf("ya.ru", "vk.com", "gosuslugi.ru", "sberbank.ru", "ivi.ru")

    /** Заграничный контроль: MASQUE-эндпоинт (SNI=ivi.ru на нём проходит ТСПУ — полевые журналы). */
    private const val FOREIGN_IP = "162.159.198.2"
    private const val FOREIGN_SNI = "ivi.ru"
    private const val PORT = 443
    private const val TIMEOUT_MS = 4000
    private const val UDP_TIMEOUT_MS = 2000

    /** Сводные флаги прогона для [classify] (чистая функция — покрыта SelfCheck). */
    data class Flags(
        val ruOk: Int,
        val ruTotal: Int,
        val foreignTcp: Boolean,
        val foreignUdp: Boolean,
        val dohRu: Boolean,
        val dohForeign: Boolean,
        val systemDnsForeign: Boolean,
        /** Жив ли заграничный контроль с нейтральным SNI (false при белом живом = SNI-фильтрация). */
        val foreignNeutralSni: Boolean = true
    )

    /** Вердикт одной строкой по флагам: какая картина у сети и что из этого следует. */
    fun classify(f: Flags): String = when {
        f.ruTotal > 0 && f.ruOk == 0 && !f.dohRu ->
            "ПЕРИМЕТР: НЕ ДОСТИЖИМО ДАЖЕ RU — похоже на локальный блэкаут; проверьте саму сеть (Wi-Fi/мобильная связь)"
        f.foreignTcp && !f.foreignNeutralSni && f.foreignUdp ->
            "СЦЕНАРИЙ A (БЕЛЫЕ ТОЛЬКО SNI, UDP ЖИВ): заграница по IP достижима, но TLS идёт лишь с белым SNI — стратегия: QUIC/AWG с белым SNI (ivi.ru…) или иной не-TCP/TLS транспорт"
        f.foreignTcp && !f.foreignNeutralSni && !f.foreignUdp ->
            "СЦЕНАРИЙ B (БЕЛЫЕ ТОЛЬКО SNI, UDP МЁРТВ): только TCP/443 с белым SNI — стратегия: маскировка под разрешённое на 443; WireGuard/QUIC по UDP хода не имеют"
        f.foreignTcp && f.foreignUdp ->
            "ПЕРИМЕТР ОТКРЫТ: заграничные IP живы по TCP и UDP — штатный подбор WARP должен работать"
        f.foreignTcp && !f.foreignUdp ->
            "TCP ЗА ГРАНИЦУ ПРОХОДИТ, UDP/443 НЕТ: ищите TCP-пути (маскировка под разрешённое, MASQUE H2); по UDP (WireGuard/QUIC) хода нет"
        !f.foreignTcp && f.foreignUdp ->
            "TCP ЗА ГРАНИЦУ РЕЖЕТСЯ, UDP/443 ЖИВ: кандидат — QUIC/MASQUE по UDP; TCP-подбор к загранице мёртв"
        else ->
            "СЦЕНАРИЙ C (ИЗОЛЯЦИЯ RU AS): ТОЛЬКО RU — заграничные IP недостижимы ни по TCP, ни по UDP (изоляция по IP); без импортированного RU-моста наружу не выйти"
    }

    private object TrustAll : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    private fun elapsedMs(startNs: Long): Long = (System.nanoTime() - startNs) / 1_000_000

    private fun firstIpv4(host: String): String? =
        runCatching {
            InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }?.hostAddress
        }.getOrNull()

    /** TCP + TLS (trust-all, только разведка) до ip:443 с заданным SNI; живой ли ответ. */
    private fun tlsProbe(ip: String, sni: String, log: (String) -> Unit): Boolean {
        val plain = Socket()
        val t0 = System.nanoTime()
        try {
            plain.tcpNoDelay = true
            plain.connect(InetSocketAddress(ip, PORT), TIMEOUT_MS)
        } catch (e: Exception) {
            log("• $sni ($ip:$PORT): TCP не подключился за ${elapsedMs(t0)} мс — ${e.javaClass.simpleName}: ${e.message}")
            runCatching { plain.close() }
            return false
        }
        val tcpMs = elapsedMs(t0)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(TrustAll), null)
        val ssl = ctx.socketFactory.createSocket(plain, sni, PORT, true) as SSLSocket
        val t1 = System.nanoTime()
        return try {
            runCatching {
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(sni))
                params.applicationProtocols = arrayOf("h2")
                params.endpointIdentificationAlgorithm = null
                ssl.sslParameters = params
            }
            ssl.soTimeout = TIMEOUT_MS
            ssl.startHandshake()
            val subject = runCatching {
                (ssl.session.peerCertificates.firstOrNull() as? X509Certificate)?.subjectDN?.name
            }.getOrNull() ?: "?"
            log("• $sni ($ip:$PORT): TCP ${tcpMs} мс + TLS ${elapsedMs(t1)} мс OK, серт: ${subject.take(90)}")
            true
        } catch (e: Exception) {
            log("• $sni ($ip:$PORT): TCP ${tcpMs} мс, TLS НЕ прошёл за ${elapsedMs(t1)} мс — ${e.javaClass.simpleName}: ${e.message}")
            false
        } finally {
            runCatching { ssl.close() }
        }
    }

    /** QUIC VersionNegotiation-проба (пакет из MasqueProbe): отвечает ли живой QUIC-сервер. */
    private fun quicVnProbe(ip: String, log: (String) -> Unit): Boolean {
        val random = SecureRandom()
        val dcid = ByteArray(8).also { random.nextBytes(it) }
        val scid = ByteArray(8).also { random.nextBytes(it) }
        val packet = MasqueProbe.quicInitialProbePacket(0xDEADBEEF.toInt(), dcid, scid, 16)
        val socket = DatagramSocket()
        socket.soTimeout = UDP_TIMEOUT_MS
        val answer = try {
            socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName(ip), PORT))
            val buf = ByteArray(2048)
            val resp = DatagramPacket(buf, buf.size)
            socket.receive(resp)
            resp.data.copyOf(resp.length)
        } catch (e: Exception) {
            ByteArray(0)
        } finally {
            runCatching { socket.close() }
        }
        return if (answer.isEmpty()) {
            log("• QUIC $ip:$PORT/udp: тишина за $UDP_TIMEOUT_MS мс")
            false
        } else {
            log("• QUIC $ip:$PORT/udp: ${MasqueProbe.describeQuicResponse(answer)}")
            true
        }
    }

    private fun dohProbe(url: String, label: String, log: (String) -> Unit): Boolean {
        val resp = runCatching {
            HttpClient(5000).get(url, headers = mapOf("Accept" to "application/dns-json"))
        }.getOrNull()
        val ok = resp?.status == 200
        log("• DoH $label: ${if (ok) "OK (HTTP 200)" else "НЕ достучились (${resp?.status ?: "ошибка сети"})"}")
        return ok
    }

    /**
     * Полный прогон зонда: RU-цели (DNS+TCP/TLS+UDP), заграничный контроль,
     * системный DNS по загранице, DoH RU и заграничный. Итог — [classify].
     */
    fun run(log: (String) -> Unit, onResult: (String) -> Unit = {}) {
        log("=== ЗОНД ПЕРИМЕТРА (RU) ===")
        log("Цель: понять, что вообще выживает на этой сети при изоляционных режимах:")
        log("заграница по TCP/UDP, TLS по SNI, российские облака/сервисы, DNS и DoH.")
        log("Чистая разведка: туннель не трогаем, ключи не используем.")

        var ruOk = 0
        for (host in RU_HOSTS) {
            val ip = firstIpv4(host)
            if (ip == null) {
                log("• $host: DNS не дал IPv4 (системный резолвер)")
                continue
            }
            val tlsOk = tlsProbe(ip, host, log)
            val udpOk = quicVnProbe(ip, log)
            if (tlsOk || udpOk) ruOk++
            log("• $host ($ip): итог цели — TCP/TLS=${if (tlsOk) "жив" else "нет"}, UDP/QUIC=${if (udpOk) "жив" else "нет"}")
        }

        log("--- Заграничный контроль ($FOREIGN_IP) ---")
        val foreignTcp = tlsProbe(FOREIGN_IP, FOREIGN_SNI, log)
        log("--- Заграничный контроль с нейтральным SNI (отличить SNI-фильтрацию от изоляции по IP) ---")
        val foreignNeutral = tlsProbe(FOREIGN_IP, "example.com", log)
        val foreignUdp = quicVnProbe(FOREIGN_IP, log)

        log("--- DNS ---")
        val dnsRu = firstIpv4("ya.ru") != null
        val dnsForeignHost = firstIpv4("one.one.one.one") != null
        log("• Системный DNS: ya.ru ${if (dnsRu) "резолвится" else "НЕ резолвится"}, заграничный хост ${if (dnsForeignHost) "резолвится" else "НЕ резолвится"}")

        val dohRu = dohProbe("https://dns.yandex.net/dns-query?name=ya.ru&type=A", "RU (Яндекс)", log)
        val dohForeign = dohProbe("https://cloudflare-dns.com/dns-query?name=ya.ru&type=A", "заграничный (Cloudflare)", log)

        val flags = Flags(
            ruOk = ruOk,
            ruTotal = RU_HOSTS.size,
            foreignTcp = foreignTcp,
            foreignUdp = foreignUdp,
            dohRu = dohRu,
            dohForeign = dohForeign,
            systemDnsForeign = dnsForeignHost,
            foreignNeutralSni = foreignNeutral
        )
        val verdict = classify(flags)
        log("=== ИТОГ ЗОНДА ПЕРИМЕТРА ===")
        log("• RU-целей живо: $ruOk из ${RU_HOSTS.size}; заграница TCP=${if (foreignTcp) "жив" else "нет"}, UDP/QUIC=${if (foreignUdp) "жив" else "нет"}, нейтральный SNI=${if (foreignNeutral) "жив" else "нет"}; DoH RU=${if (dohRu) "жив" else "нет"}, заграница=${if (dohForeign) "жив" else "нет"}")
        log("ВЕРДИКТ: $verdict")
        if (!foreignTcp && !foreignUdp && ruOk > 0) {
            log("Пояснение: при такой картине наружу ведёт только RU-мост; своего сервера у проекта нет —")
            log("варианты: бесплатный облачный мост на free-tier аккаунте пользователя (см. журнал выше, какие RU-цели живы) — позже.")
        }
        onResult(verdict)
    }
}
